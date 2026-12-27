// Package collect gets the facts about an MCP server from the network and runs the checks on them. It never calls a tool.
package collect

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/rules"
)

// Input is what somebody wants to have checked. At least one of the first three is needed.
type Input struct {
	// Endpoint is the address of a remote server.
	Endpoint string
	// Repository is an address on GitHub, with an optional subfolder.
	Repository string
	// Package is npm:name or pypi:name, with an optional @version. A bare name is looked up on npm, then on PyPI.
	Package string
	// ToolList is a pasted answer of tools/list, used when the server does not list its tools to us.
	ToolList []byte
	// Listing holds the texts and addresses of the maker, as far as they are known.
	Listing check.Listing
	// Reach is asked before the server that a repository or package names gets its first request, for a service that limits what it sends to
	// one host. Without its yes the server is not tested.
	Reach func(ctx context.Context, endpoint string) bool `json:"-"`
}

// Options are the few things a caller decides.
type Options struct {
	// AllowLocal permits an endpoint on this computer, also without HTTPS and on any port. Only for a program that somebody runs on their own machine.
	AllowLocal bool
	// Dial replaces the guarded dialer of this module. It has to refuse private addresses itself, with an error that wraps guard.ErrBlocked.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Now is the clock, time.Now if nil.
	Now func() time.Time
	// GitHubToken allows more requests an hour. It needs no rights and goes to api.github.com only.
	GitHubToken string
	// TokenRefused is called when GitHub does not accept the token. The audit goes on without it.
	TokenRefused func()

	// Open replaces ReadArchive for a package or bundle that was fetched from this address, for a service that opens files of strangers
	// only behind a wall. Its errors make the package count as one that could not be opened.
	Open func(ctx context.Context, address string, data []byte) (manifest []byte, secrets []check.Secret, err error)

	// Command starts a local server and talks to it. Only for a program that somebody runs on their own machine.
	Command *Command
	// AccessToken is the sign-in of a person. It goes to the endpoint only, and never where a redirect leads.
	AccessToken string
	// Prompts also asks for the list of prompts.
	Prompts bool
	// Project replaces what is looked up about the package and the repository with what lies on the disk.
	Project *Project
	// Offline asks nobody but the server itself.
	Offline bool
	// OwnName leaves out the check that asks a second time under the name of an assistant.
	OwnName bool
	// Waiting is called when a local server has not answered for a while.
	Waiting func()

	limits  limits
	rootCAs *x509.CertPool
}

// Project is what a folder on the disk says about its server.
type Project struct {
	Files   check.Files
	Package check.Package
	Repo    check.Repo
}

// Report is the result of an audit.
type Report struct {
	// RulesDate is the day the rules were read.
	RulesDate string
	// Findings holds one finding for each check, in the order of the rules.
	Findings []check.Finding
	// Facts is everything that was observed. Nothing in it is cleaned: addresses, headers, texts and files are as received and may hold keys.
	// Never show, log or store it as it is. Only the findings are cleaned.
	Facts check.Facts
	// Requests is how many requests were sent.
	Requests int
}

// ErrNothingToCheck means that the input names neither an endpoint nor a repository nor a package.
var ErrNothingToCheck = errors.New("nothing to check")

type audit struct {
	c     *client
	input Input
	opts  Options
	facts check.Facts

	mu       sync.Mutex
	findings []check.Finding
	found    func(check.Finding)
}

// Run audits a server. It hands over each finding as soon as it is known, never two at the same time, and returns all of them in order at the end.
// Without an endpoint the package and the repository come first, because they may name a remote server and contain the tool list.
func Run(ctx context.Context, in Input, opts Options, found func(check.Finding)) (Report, error) {
	if in.Endpoint == "" && in.Repository == "" && in.Package == "" && opts.Command == nil {
		return Report{}, ErrNothingToCheck
	}
	a := &audit{input: in, opts: opts, found: found, c: newClient(opts, opts.AllowLocal && LocalEndpoint(in.Endpoint))}
	defer a.c.close()
	ctx, cancel := context.WithTimeout(ctx, a.c.limits.audit)
	defer cancel()
	a.facts = check.Facts{Now: a.c.now(), Endpoint: in.Endpoint, Listing: in.Listing}

	if in.Endpoint != "" || opts.Command != nil {
		var wait sync.WaitGroup
		wait.Go(func() { a.packages(ctx); a.evaluate(check.PackagePart) })
		a.remote(ctx)
		wait.Wait()
	} else {
		a.packages(ctx)
		a.evaluate(check.PackagePart)
		a.remote(ctx)
	}
	a.papers(ctx)
	a.evaluate(check.PapersPart)
	check.Sort(a.findings)
	return Report{RulesDate: rules.Date, Findings: a.findings, Facts: a.facts, Requests: int(min(a.c.requests.Load(), a.c.limits.requests) + min(a.c.lookups.Load(), a.c.limits.requests))}, nil
}

func (a *audit) remote(ctx context.Context) {
	a.server(ctx)
	a.toolList()
	a.evaluate(check.ServerPart)
}

// toolList takes the pasted list when the server did not show its tools.
func (a *audit) toolList() {
	f := &a.facts
	if f.Server.Listed {
		return
	}
	pasted := a.input.ToolList
	if pasted == nil && a.input.Endpoint == "" && a.opts.Command == nil {
		pasted = bundledTools(f.Files.Manifest)
	}
	if pasted == nil {
		f.ToolsReason = cmp.Or(f.Server.ListReason, "needs_tool_list")
		return
	}
	var err error
	if f.Tools, f.MoreTools, err = check.ParseTools(pasted); errors.Is(err, check.ErrLargeTool) {
		f.ToolsReason = "too_large"
	} else if err != nil {
		f.ToolsReason = "unreadable_list"
	}
}

func (a *audit) evaluate(part check.Part) {
	findings := check.Evaluate(&a.facts, part)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.findings = slices.Concat(a.findings, findings)
	if a.found == nil {
		return
	}
	for _, f := range findings {
		a.found(f)
	}
}
