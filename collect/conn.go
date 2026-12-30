package collect

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// Conn is an open connection to a server, for the own tests of a maker and for the comparison with another server.
type Conn struct {
	Name, Version string
	s             *session
	info          info
}

// Answer is what a server answered to one message.
type Answer struct {
	Result json.RawMessage
	// Failed is the text of an error, Code its number.
	Failed string
	Code   int
	Took   time.Duration
}

// ErrSignIn means that the server asks for a sign-in, or refuses the one we have.
var ErrSignIn = errors.New("the server asks for a sign-in")

// told is an error with a text for people. What it was stays known.
type told struct {
	text string
	error
}

func (t told) Error() string { return t.text }
func (t told) Unwrap() error { return t.error }

// callTime is how long Claude waits for a tool.
const callTime = 240 * time.Second

// Open connects to the endpoint, or starts the command of the options.
func Open(ctx context.Context, endpoint string, opts Options) (*Conn, error) {
	c := newClient(opts, opts.AllowLocal && LocalEndpoint(endpoint))
	c.limits.requests = 1000
	s := &session{c: c, endpoint: endpoint, name: ourName, token: opts.AccessToken}
	if opts.Command != nil {
		p, err := start(ctx, c, *opts.Command)
		if err != nil {
			return nil, err
		}
		s.pipe = p
	}
	i, r, err := s.open(ctx)
	conn := &Conn{Name: i.name, Version: i.version, s: s, info: i}
	switch {
	case err == nil && r.refused():
		err = ErrSignIn
	case err == nil && !r.ok():
		err = errors.New(problemOr(r.problem(), "the server did not answer as MCP"))
	case err != nil && s.pipe != nil:
		err = told{strings.TrimSpace(problem(err) + " " + s.pipe.errors.last()), err}
	case err != nil:
		err = told{problem(err), err}
	}
	if err != nil {
		conn.Close(ctx)
		return nil, err
	}
	return conn, nil
}

func problemOr(s, other string) string {
	if s == "" {
		return other
	}
	return check.Clean(s, 600)
}

// Lists returns the tools and the prompts. It takes no longer than a whole audit.
func (c *Conn) Lists(ctx context.Context) (tools []check.Tool, prompts []check.Prompt, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.s.c.limits.audit)
	defer cancel()
	tools, more, r, err := c.s.list(ctx)
	switch {
	case err != nil:
		return nil, nil, told{problem(err), err}
	case r.refused():
		return nil, nil, ErrSignIn
	case !r.ok():
		return nil, nil, errors.New(problemOr(r.problem(), "the tools were not listed"))
	case more:
		return nil, nil, told{"the tool list was not read to its end", ErrTooLarge}
	}
	if c.info.prompts {
		prompts, _ = c.s.promptList(ctx)
		if err := ctx.Err(); err != nil {
			return nil, nil, told{problem(err), err}
		}
	}
	return tools, prompts, nil
}

// Call sends any message. This package itself never calls a tool; see the package run.
func (c *Conn) Call(ctx context.Context, name string, params map[string]any) (Answer, error) {
	limit := c.s.c.limits.request
	c.s.c.limits.request = callTime
	defer func() { c.s.c.limits.request = limit }()
	begin := c.s.c.now()
	r, err := c.s.call(ctx, method(name), params)
	a := Answer{Result: r.result, Took: c.s.c.now().Sub(begin)}
	switch {
	case err != nil:
		return a, errors.New(problem(err))
	case r.refused():
		return a, ErrSignIn
	case r.err != nil:
		a.Failed, a.Code = r.err.Message, r.err.Code
	case !r.rpc:
		return a, errors.New(problemOr(r.problem(), "the server did not answer as MCP"))
	}
	return a, nil
}

// Close ends the connection, and the server if we started it.
func (c *Conn) Close(ctx context.Context) {
	if c.s.pipe != nil {
		c.s.pipe.stop()
	} else {
		c.s.close(ctx)
	}
	c.s.c.close()
}

// Web sends single requests with the guard and the limits of this package, for the test of the sign-in.
type Web struct{ c *client }

// Page is the answer to one request.
type Page struct {
	Status int
	Header http.Header
	Body   []byte
	Took   time.Duration
}

// NewWeb returns a client for everything that belongs to one endpoint.
func NewWeb(endpoint string, opts Options) *Web {
	c := newClient(opts, opts.AllowLocal && LocalEndpoint(endpoint))
	c.limits.requests, c.limits.request = 200, 35*time.Second
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Web{c}
}

// Send sends one request and does not follow a redirect, because the next address may be a stranger who must not see the sign-in.
func (w *Web) Send(ctx context.Context, method, address string, header http.Header, body []byte) (Page, error) {
	r, err := w.c.fetch(ctx, method, address, body, header)
	if err != nil {
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err // the address may hold a code or a key
		}
		return Page{}, err
	}
	return Page{r.status, r.header, r.body, r.took}, nil
}
