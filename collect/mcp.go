package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/guard"
)

// The versions we speak: the newest one without a handshake, and the last one with it.
const (
	modernVersion = "2026-07-28"
	legacyVersion = "2025-11-25"
)

// method is everything we ever send to a server. There is no method for calling a tool, on purpose.
type method string

const (
	discover    method = "server/discover"
	initialize  method = "initialize"
	initialized method = "notifications/initialized"
	listTools   method = "tools/list"
	listPrompts method = "prompts/list"
	readUI      method = "resources/read"
	unknown     method = "mcplibrary/unknown"
)

const (
	ourName   = "MCPLibraryAudit"
	otherName = "claude-ai"
	maxPages  = 10 // of a list, in an audit of the website
	metaKey   = "io.modelcontextprotocol/"
)

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
	named   bool            // the answer says that it is JSON-RPC, so it is not the error of any other API
}

// reply is the answer to one message. rpc says that it was a JSON-RPC response.
type reply struct {
	status int
	header http.Header
	rpc    bool
	result json.RawMessage
	err    *rpcError
	body   []byte
}

func (r reply) ok() bool { return r.rpc && r.err == nil }

// problem describes an answer that was not what we asked for.
func (r reply) problem() string {
	if r.err != nil {
		return check.Plain(r.err.Message, 1000)
	}
	return check.Plain(string(r.body[:min(len(r.body), 4000)]), 1000)
}

// parseMessage reads a JSON-RPC response. Requests and notifications of the server are not one.
func parseMessage(data []byte) (result json.RawMessage, failure *rpcError, ok bool) {
	var m struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
		Named  string          `json:"jsonrpc"`
	}
	if strings.HasPrefix(strings.TrimSpace(string(data[:min(len(data), 100)])), "[") {
		var first json.RawMessage // the others could be millions of tiny ones
		d := json.NewDecoder(bytes.NewReader(data))
		if _, err := d.Token(); err != nil || !d.More() || d.Decode(&first) != nil {
			return nil, nil, false
		}
		data = first
	}
	if check.Unmarshal(data, &m) != nil || m.Result == nil && m.Error == nil {
		return nil, nil, false
	}
	if m.Error != nil {
		m.Error.named = m.Named == "2.0"
	}
	return m.Result, m.Error, true
}

// session is one connection to the server, with or without a handshake.
type session struct {
	c        *client
	endpoint string
	name     string
	origin   string
	modern   bool
	version  string
	id       string
	next     int
	old      *oldStream
	// token is the sign-in of a person, pipe the local server instead of an endpoint.
	token string
	pipe  *pipe
	// refusal is the answer of a server that asked for a sign-in at first, before the older greeting worked.
	refusal *reply
	// wrong is the first thing that other clients would refuse.
	wrong string
}

// released are the versions of the protocol before the one without a handshake. The official TypeScript client still takes the first one, a draft.
var released = []string{"2024-10-07", "2024-11-05", "2025-03-26", "2025-06-18", legacyVersion}

type info struct {
	versions                                                 []string
	name, title, version, description, instructions, website string
	icons                                                    []string
	prompts, tools                                           bool
}

func (s *session) message(m method, params map[string]any) []byte {
	if params == nil {
		params = map[string]any{}
	}
	capabilities := map[string]any{"extensions": map[string]any{"io.modelcontextprotocol/ui": map[string]any{"mimeTypes": []string{"text/html;profile=mcp-app"}}}}
	client := map[string]any{"name": s.name, "version": "1.0"}
	if s.modern {
		params["_meta"] = map[string]any{metaKey + "protocolVersion": s.version, metaKey + "clientInfo": client, metaKey + "clientCapabilities": capabilities}
	}
	if m == initialize {
		params = map[string]any{"protocolVersion": legacyVersion, "clientInfo": client, "capabilities": capabilities}
	}
	body := map[string]any{"jsonrpc": "2.0", "method": m, "params": params}
	if m != initialized {
		s.next++
		body["id"] = s.next
	}
	data, _ := json.Marshal(body)
	return data
}

func (s *session) header(m method, params map[string]any) http.Header {
	h := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}}
	if s.origin != "" {
		h.Set("Origin", s.origin)
	}
	if s.id != "" {
		h.Set("Mcp-Session-Id", s.id)
	}
	if s.token != "" {
		h.Set("Authorization", "Bearer "+s.token)
	}
	if m != initialize {
		h.Set("Mcp-Protocol-Version", s.version)
	}
	if s.modern {
		h.Set("Mcp-Method", string(m))
		if uri, ok := params["uri"].(string); ok {
			h.Set("Mcp-Name", uri)
		}
		if name, ok := params["name"].(string); ok {
			h.Set("Mcp-Name", name)
		}
	}
	return h
}

// call sends one message and reads its answer. How a server introduces itself is short, and many tiny values in it would need much memory.
func (s *session) call(ctx context.Context, m method, params map[string]any) (reply, error) {
	r, err := s.exchange(ctx, m, params)
	large := (m == discover || m == initialize) && (len(r.result) > maxDocument || r.err != nil && len(r.err.Data) > maxDocument) ||
		(m == readUI || m == listPrompts) && check.Values(r.result) > check.MaxToolValues
	if err == nil && large {
		return reply{status: r.status, header: r.header}, ErrTooLarge
	}
	return r, err
}

// exchange takes the answer as JSON or from an event stream.
func (s *session) exchange(ctx context.Context, m method, params map[string]any) (reply, error) {
	ctx, cancel := context.WithTimeout(ctx, s.c.limits.request)
	defer cancel()
	header := s.header(m, params)
	body := s.message(m, params)
	if s.pipe != nil {
		return s.pipe.call(ctx, s.next, m, body)
	}
	if s.old != nil {
		return s.old.call(ctx, s.c, m, body, header)
	}
	resp, err := s.c.send(ctx, http.MethodPost, s.endpoint, body, header)
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	r := reply{status: resp.StatusCode, header: resp.Header}
	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if kind != "text/event-stream" {
		if r.body, err = s.c.read(resp.Body); err != nil {
			return r, err
		}
		r.result, r.err, r.rpc = parseMessage(r.body)
		s.sameID(m, r, r.body)
		return r, nil
	}
	err = events(resp.Body, s.c.limits.body, func(_, data string) bool {
		r.result, r.err, r.rpc = parseMessage([]byte(data))
		s.sameID(m, r, []byte(data))
		return !r.rpc
	})
	return r, err
}

// sameID notes an answer that names another question. Official clients wait on for the right one. What answers a notification they do not read.
func (s *session) sameID(m method, r reply, message []byte) {
	var v struct {
		ID json.RawMessage `json:"id"`
	}
	if m == initialized || !r.ok() || check.Unmarshal(message, &v) != nil {
		return
	}
	if id := strings.Trim(string(v.ID), `"`); id != strconv.Itoa(s.next) {
		s.wrong = cmp.Or(s.wrong, fmt.Sprintf("we asked with the id %d, the answer has the id %s", s.next, check.Clean(cmp.Or(id, "none"), 60)))
	}
}

var signInWords = regexp.MustCompile(`(?i)\b(unauthori[sz]ed|unauthenticated|not authenticated|authentication (is )?required|(missing|invalid) (access |bearer |api )?(token|key))\b`)

// refused says that the server wants a sign-in.
func (r reply) refused() bool {
	challenge := r.header.Get("WWW-Authenticate") != ""
	return r.status == http.StatusUnauthorized || challenge && !r.ok() || r.err != nil && signInWords.MatchString(r.err.Message)
}

// final says that trying another way to connect makes no sense.
func final(ctx context.Context, err error) bool {
	return ctx.Err() != nil || certificateError(err) != "" || slices.ContainsFunc([]error{guard.ErrBlocked, errScheme, errPort, errRequests, errAway},
		func(e error) bool { return errors.Is(err, e) })
}

// open connects as the specification asks: first without a handshake, then with it, and last over the old transport.
// If the old transport fails too, the answer before it counts. The reply to the initialized message does not matter.
func (s *session) open(ctx context.Context) (info, reply, error) {
	if s.pipe != nil {
		return s.openPipe(ctx)
	}
	s.modern, s.version = true, modernVersion
	r, err := s.call(ctx, discover, nil)
	if err != nil && final(ctx, err) {
		return info{}, r, err
	}
	var known []string
	if err == nil {
		if firewall(r) != "" {
			return info{}, r, nil
		}
		// Some servers ask for a sign-in only because they do not know this method, and show their list to older clients.
		if r.refused() {
			first := r
			s.refusal = &first
		}
		known = supported(r)
		if r.ok() && (slices.Contains(known, modernVersion) || len(known) > 0 && !slices.ContainsFunc(known, legacy)) {
			return s.modernInfo(r, known), r, nil
		}
	}
	s.modern, s.version = false, legacyVersion
	r, err = s.call(ctx, initialize, nil)
	if s.refusal != nil && (err != nil || !r.ok()) {
		s.modern, s.version = true, modernVersion
		return info{}, *s.refusal, nil
	}
	if err != nil {
		return info{}, r, err
	}
	if !r.ok() && !r.rpc && slices.Contains([]int{http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed}, r.status) {
		if s.old, err = openOld(ctx, s.c, s.endpoint, s.header(initialize, nil)); err != nil {
			if r.status == http.StatusMethodNotAllowed && len(r.body) == 0 {
				r.body = []byte(problem(err))
			}
			return info{}, r, nil
		}
		if r, err = s.call(ctx, initialize, nil); err != nil {
			return info{}, r, err
		}
	}
	if !r.ok() {
		return info{versions: known}, r, nil
	}
	i := s.legacyInfo(r)
	i.versions = append(i.versions, known...)
	s.id = r.header.Get("Mcp-Session-Id")
	_, _ = s.call(ctx, initialized, nil)
	return i, r, nil
}

func legacy(version string) bool { return version < modernVersion }

// supported returns the versions a modern server names, in its result or in its error.
func supported(r reply) []string {
	var v struct {
		SupportedVersions []string `json:"supportedVersions"`
		Supported         []string `json:"supported"`
	}
	if r.err != nil {
		_ = check.Unmarshal(r.err.Data, &v)
	} else {
		_ = check.Unmarshal(r.result, &v)
	}
	return append(v.SupportedVersions, v.Supported...)
}

type implementation struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Version     string `json:"version"`
	Description string `json:"description"`
	WebsiteURL  string `json:"websiteUrl"`
	Icons       []struct {
		Src string `json:"src"`
	} `json:"icons"`
}

func (p implementation) info(instructions string) info {
	i := info{name: p.Name, title: p.Title, version: p.Version, description: p.Description, website: p.WebsiteURL, instructions: instructions}
	for _, icon := range p.Icons {
		i.icons = append(i.icons, icon.Src)
	}
	return i
}

func (s *session) modernInfo(r reply, versions []string) info {
	var v struct {
		Meta struct {
			ServerInfo implementation `json:"io.modelcontextprotocol/serverInfo"`
		} `json:"_meta"`
		Instructions string                     `json:"instructions"`
		Capabilities map[string]json.RawMessage `json:"capabilities"`
	}
	_ = check.Unmarshal(r.result, &v)
	i := v.Meta.ServerInfo.info(v.Instructions)
	i.prompts, i.tools = v.Capabilities["prompts"] != nil, v.Capabilities["tools"] != nil
	i.versions = versions
	return i
}

func (s *session) legacyInfo(r reply) info {
	var v struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		ServerInfo      implementation             `json:"serverInfo"`
		Instructions    string                     `json:"instructions"`
		Capabilities    map[string]json.RawMessage `json:"capabilities"`
	}
	_ = check.Unmarshal(r.result, &v)
	i := v.ServerInfo.info(v.Instructions)
	i.prompts, i.tools = v.Capabilities["prompts"] != nil, v.Capabilities["tools"] != nil
	switch {
	case !slices.Contains(released, v.ProtocolVersion):
		s.wrong = "we asked for the protocol version " + legacyVersion + ", the answer names " + check.Clean(cmp.Or(v.ProtocolVersion, "none"), 60)
	case !named(r.result): // an empty text is fine for the official clients
		s.wrong = "the answer to initialize has no serverInfo with name and version"
	}
	i.versions = []string{v.ProtocolVersion}
	s.version = v.ProtocolVersion
	return i
}

// named says that serverInfo has a name and a version, as the official clients ask for.
func named(result json.RawMessage) bool {
	var v struct {
		ServerInfo map[string]json.RawMessage `json:"serverInfo"`
	}
	_ = check.Unmarshal(result, &v)
	return !slices.ContainsFunc([]string{"name", "version"}, func(field string) bool {
		var s *string
		return check.Unmarshal(v.ServerInfo[field], &s) != nil || s == nil
	})
}

// list reads the tool list page by page. It stops where check.ParseTools would stop in one long page.
func (s *session) list(ctx context.Context) (tools []check.Tool, more bool, last reply, err error) {
	params := map[string]any{}
	asked := map[string]bool{}
	size, values := 0, 0
	for range s.c.pages {
		last, err = s.call(ctx, listTools, params)
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			err = fmt.Errorf("no answer in %.0f seconds", s.c.limits.request.Seconds())
		}
		if err != nil || !last.ok() {
			return nil, false, last, err
		}
		page, more, err := check.ParseTools(last.result)
		if errors.Is(err, check.ErrLargeTool) {
			if len(tools) > 0 {
				return tools, true, last, nil
			}
			err = ErrTooLarge
		}
		if err != nil {
			return nil, false, last, err
		}
		var next struct {
			Cursor string `json:"nextCursor"`
		}
		_ = check.Unmarshal(last.result, &next)
		if asked[next.Cursor] {
			s.wrong = cmp.Or(s.wrong, "tools/list gives the same nextCursor again and again, so its end never comes")
			// A server that does not know pages sends the first one again.
			page = slices.DeleteFunc(page, func(t check.Tool) bool {
				return slices.ContainsFunc(tools, func(old check.Tool) bool { return bytes.Equal(old.Raw, t.Raw) })
			})
			more = true
		}
		tools = append(tools, page...)
		for _, t := range page {
			size += len(t.Raw)
			values += t.Values()
		}
		if more || len(tools) > check.MaxTools || size > check.MaxToolBytes || values > check.MaxToolValues {
			return tools[:min(len(tools), check.MaxTools)], true, last, nil
		}
		if next.Cursor == "" {
			return tools, false, last, nil
		}
		asked[next.Cursor] = true
		params = map[string]any{"cursor": next.Cursor}
	}
	return tools, true, last, nil
}

// promptList reads the first pages of the prompts. A server without them, or with a broken list, has none.
// closed says that the server asks for a sign-in first.
func (s *session) promptList(ctx context.Context) (out []check.Prompt, closed bool) {
	params, size := map[string]any{}, 0
	for range s.c.pages {
		r, err := s.call(ctx, listPrompts, params)
		if size += len(r.result); size > check.MaxToolBytes {
			return out, false
		}
		var page struct {
			Prompts []check.Prompt `json:"prompts"`
			Cursor  string         `json:"nextCursor"`
		}
		if err == nil && r.refused() {
			return out, true
		}
		if err != nil || !r.ok() || check.Unmarshal(r.result, &page) != nil {
			return out, false
		}
		out = append(out, page.Prompts...)
		if page.Cursor == "" || page.Cursor == params["cursor"] || len(out) > check.MaxTools {
			return out[:min(len(out), check.MaxTools)], false
		}
		params = map[string]any{"cursor": page.Cursor}
	}
	return out, false
}

// close ends the session at the server, as a polite client does.
func (s *session) close(ctx context.Context) {
	if s.old != nil {
		s.old.close()
	}
	if s.id != "" {
		h := http.Header{"Mcp-Session-Id": {s.id}, "Mcp-Protocol-Version": {s.version}}
		if s.token != "" {
			h.Set("Authorization", "Bearer "+s.token)
		}
		_, _ = s.c.fetch(ctx, http.MethodDelete, s.endpoint, nil, h)
	}
}

// oldStream is the deprecated HTTP+SSE transport: messages go out by POST, answers come back on one stream.
type oldStream struct {
	address string
	replies chan reply
	close   func()
	// err is why the stream ended. It is set before replies is closed.
	err error
}

// openOld waits for the first event no longer than for any other answer; the stream itself may stay open.
func openOld(ctx context.Context, c *client, endpoint string, header http.Header) (*oldStream, error) {
	ctx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(c.limits.request, cancel)
	header.Del("Content-Type")
	header.Set("Accept", "text/event-stream")
	resp, err := c.send(ctx, http.MethodGet, endpoint, nil, header) //nolint:bodyclose // the goroutine below closes it
	if err != nil {
		cancel()
		return nil, err
	}
	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || kind != "text/event-stream" {
		_ = resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("a GET request gets HTTP status %d and no event stream", resp.StatusCode)
	}
	o := &oldStream{replies: make(chan reply), close: cancel}
	address := make(chan string)
	go func() {
		defer func() { _ = resp.Body.Close() }()
		defer close(o.replies)
		defer close(address)
		o.err = events(resp.Body, c.limits.body, func(name, data string) bool {
			if name == "endpoint" {
				select {
				case address <- data:
					return true
				case <-ctx.Done():
					return false
				}
			}
			r := reply{status: http.StatusOK, header: http.Header{}}
			if r.result, r.err, r.rpc = parseMessage([]byte(data)); !r.rpc {
				return true
			}
			select {
			case o.replies <- r:
				return true
			case <-ctx.Done():
				return false
			}
		})
	}()
	select {
	case relative, ok := <-address:
		if o.address = sameHost(endpoint, relative); ok && o.address != "" && timer.Stop() {
			return o, nil
		}
	case <-ctx.Done():
	}
	cancel()
	return nil, errors.New("no old transport")
}

// sameHost resolves the address of the event endpoint. It must stay on the host of the server.
func sameHost(endpoint, relative string) string {
	base, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	u, err := base.Parse(relative)
	if err != nil || u.Host != base.Host || u.Scheme != base.Scheme {
		return ""
	}
	return u.String()
}

func (o *oldStream) call(ctx context.Context, c *client, m method, body []byte, header http.Header) (reply, error) {
	sent, err := c.fetch(ctx, http.MethodPost, o.address, body, header)
	if err != nil || m == initialized || sent.status >= 400 {
		return reply{status: sent.status, header: sent.header, body: sent.body}, err
	}
	select {
	case r, ok := <-o.replies:
		if !ok {
			return reply{}, cmp.Or(o.err, io.ErrUnexpectedEOF)
		}
		return r, nil
	case <-ctx.Done():
		return reply{}, ctx.Err()
	}
}

// firewall names the protection that answered instead of the server, or returns an empty string.
func firewall(r reply) string {
	if r.rpc {
		return ""
	}
	page := string(r.body[:min(len(r.body), 100_000)])
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(page, w) })
	}
	switch {
	case r.header.Get("Cf-Mitigated") != "", has("cf-chl", "/cdn-cgi/challenge-platform", "Attention Required! | Cloudflare"):
		return "Cloudflare"
	case r.header.Get("X-Vercel-Mitigated") != "", has("Vercel Security Checkpoint"):
		return "Vercel"
	case r.header.Get("X-Amzn-Waf-Action") != "":
		return "AWS WAF"
	case r.header.Get("X-Datadome") != "" && r.status == http.StatusForbidden:
		return "DataDome"
	case has("_Incapsula_Resource", "Incapsula incident"):
		return "Imperva"
	case has("px-captcha"):
		return "HUMAN"
	case r.header.Get("Server") == "AkamaiGHost" && r.status == http.StatusForbidden:
		return "Akamai"
	case r.status == http.StatusForbidden && r.header.Get("WWW-Authenticate") == "" && strings.HasPrefix(r.header.Get("Content-Type"), "text/html"):
		return "a web page"
	}
	return ""
}
