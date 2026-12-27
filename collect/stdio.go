package collect

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// Command is a local server that is started by the person who checks it.
type Command struct {
	Args []string
	Dir  string
	// Env is its whole environment.
	Env []string
}

const (
	maxNoise  = 5         // lines that are kept as evidence
	maxOutput = 256 << 20 // of one server; more is a stream without an end
	stopTime  = 3 * time.Second
)

// startTime is how long a server may need for its first answer. Its package may have to be downloaded.
var startTime = 2 * time.Minute

// quietTime is how long nothing is said about waiting for it.
const quietTime = 5 * time.Second

// ErrEnded means that a local server ended before it answered.
var ErrEnded = errors.New("the server ended")

// pipe is a local server that runs. Messages go to its standard input, one in each line, and its answers come back in the same way.
type pipe struct {
	c      *client
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    io.Closer
	asked  chan []byte // answers to what the server asks of us
	exited chan struct{}
	errors *tail

	mu      sync.Mutex
	writing sync.Mutex
	waiting map[int]chan reply
	noise   []string
	lines   int
	failed  error
	answers bool
	asking  int    // the last id we used
	strange string // the first id of an answer to nothing we asked
}

// start runs the command in a group of its own, so that everything it starts ends with it.
func start(ctx context.Context, c *client, command Command) (*pipe, error) {
	if len(command.Args) == 0 {
		return nil, ErrNothingToCheck
	}
	cmd := exec.CommandContext(ctx, command.Args[0], command.Args[1:]...) //nolint:gosec // the person who runs the program names the command
	cmd.Dir, cmd.Env = command.Dir, command.Env
	group(cmd)
	cmd.Cancel = func() error { return kill(cmd) }
	cmd.WaitDelay = time.Second
	p := &pipe{c: c, cmd: cmd, exited: make(chan struct{}), asked: make(chan []byte, 16), errors: &tail{}, waiting: map[int]chan reply{}}
	cmd.Stderr = p.errors
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p.in, p.out = in, out
	go func() {
		for answer := range p.asked {
			_ = p.write(answer)
		}
	}()
	go func() {
		err := p.read(out)
		close(p.asked)
		if err != nil {
			_ = kill(cmd) // nobody reads any more, so it would wait for ever
		}
		_ = cmd.Wait()
		p.end(err)
		close(p.exited)
	}()
	return p, nil
}

// read hands every answer to the call that waits for it, and keeps lines that are no messages.
func (p *pipe) read(out io.Reader) error {
	lines := bufio.NewScanner(&capped{out, maxOutput})
	lines.Buffer(make([]byte, 0, 64<<10), int(p.c.limits.body))
	for lines.Scan() {
		line := bytes.TrimSpace(lines.Bytes())
		if len(line) == 0 {
			continue
		}
		var m struct {
			Version string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
		}
		if check.Unmarshal(line, &m) != nil || m.Version == "" {
			p.mu.Lock()
			if p.lines++; len(p.noise) < maxNoise {
				p.noise = append(p.noise, check.Clean(string(line), 200))
			}
			p.mu.Unlock()
			continue
		}
		if m.Method != "" {
			if m.ID != nil {
				p.refuse(m.ID, m.Method)
			}
			continue
		}
		// Official clients take the number as a text as well.
		id, err := strconv.Atoi(strings.Trim(string(m.ID), `"`))
		if err != nil || !p.known(id) {
			p.mu.Lock()
			p.strange = cmp.Or(p.strange, check.Clean(cmp.Or(string(m.ID), "none"), 60))
			p.mu.Unlock()
			continue
		}
		r := reply{status: 200, body: bytes.Clone(line)}
		r.result, r.err, r.rpc = parseMessage(r.body)
		p.mu.Lock()
		p.answers = true
		if to := p.waiting[id]; to != nil {
			delete(p.waiting, id)
			to <- r
		}
		p.mu.Unlock()
	}
	if err := lines.Err(); errors.Is(err, bufio.ErrTooLong) || errors.Is(err, ErrTooLarge) {
		return ErrTooLarge
	}
	return nil
}

func (p *pipe) known(id int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return id > 0 && id <= p.asking
}

// refuse answers what the server asks of us. We only answer a ping. A server that asks more than it reads gets no answer.
func (p *pipe) refuse(id json.RawMessage, method string) {
	answer := `"error":{"code":-32601,"message":"not supported"}`
	if method == "ping" {
		answer = `"result":{}`
	}
	select {
	case p.asked <- fmt.Appendf(nil, `{"jsonrpc":"2.0","id":%s,%s}`, id, answer):
	default:
	}
}

func (p *pipe) write(message []byte) error {
	p.writing.Lock()
	defer p.writing.Unlock()
	_, err := p.in.Write(append(message, '\n'))
	return err
}

func (p *pipe) end(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failed = ErrEnded
	if err != nil {
		p.failed = err
	}
	for _, to := range p.waiting {
		close(to)
	}
	p.waiting = nil
}

func (p *pipe) call(ctx context.Context, id int, m method, body []byte) (reply, error) {
	to := make(chan reply, 1)
	if m != initialized {
		p.mu.Lock()
		if p.failed != nil {
			p.mu.Unlock()
			return reply{}, p.failed
		}
		p.waiting[id], p.asking = to, id
		p.mu.Unlock()
	}
	// A server that does not read its input must not hold us.
	written := make(chan error, 1)
	go func() { written <- p.write(body) }()
	if m == initialized {
		select {
		case err := <-written:
			return reply{}, err
		case <-ctx.Done():
		}
		return reply{}, nil
	}
	select {
	case r, ok := <-to:
		if !ok {
			return reply{}, p.failed
		}
		return r, nil
	case <-ctx.Done():
		p.mu.Lock()
		delete(p.waiting, id)
		p.mu.Unlock()
		return reply{}, ctx.Err()
	}
}

// stop closes the input and waits. A server that goes on is ended with everything it started.
func (p *pipe) stop() (clean bool) {
	_ = p.in.Close()
	timer := time.NewTimer(stopTime)
	defer timer.Stop()
	select {
	case <-p.exited:
		clean = true
	case <-timer.C:
	}
	_ = kill(p.cmd)
	select {
	case <-p.exited:
	case <-time.After(time.Second):
		_ = p.out.Close() // a program that left the group still holds it open
		<-p.exited
	}
	return clean
}

// tail keeps the end of what was written.
type tail struct {
	mu   sync.Mutex
	kept []byte
}

const maxTail = 4000

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.kept = append(t.kept, p...)
	if len(t.kept) > 2*maxTail {
		b := t.kept[len(t.kept)-maxTail:]
		// It starts in the middle of a line, perhaps in the middle of a secret, which nobody would see as one.
		i := bytes.IndexByte(bytes.TrimRight(b, "\r\n"), '\n')
		if i < 0 {
			i = bytes.IndexByte(b, ' ')
		}
		if i < 0 {
			i = len(b) - 1
		}
		t.kept = bytes.Clone(b[i+1:])
	}
	return len(p), nil
}

var (
	// stack are lines that say where an error happened, not what: "    at Module._load (node:internal:1)", "}", "Node.js v24.1.0".
	stack    = regexp.MustCompile(`^(\s+at .*|Node\.js v[\d.]+|[\s^~{}\]]*)$`)
	mistaken = regexp.MustCompile(`(?i)^\s*\S*(error|exception|panic)\b.*:`)
)

// last returns the last error with the two lines after it, or else the last lines, without keys and control characters.
func (t *tail) last() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	lines := slices.DeleteFunc(strings.Split(strings.ReplaceAll(string(t.kept), "\r", ""), "\n"), stack.MatchString)
	from := max(0, len(lines)-3)
	for i, line := range lines {
		if mistaken.MatchString(line) {
			from = i
		}
	}
	return check.Clean(strings.Join(lines[from:min(len(lines), from+3)], " "), 600)
}

// openPipe begins with the handshake, because older servers do not answer anything before it. A server that knows only the
// newest version refuses it at once.
func (s *session) openPipe(ctx context.Context) (info, reply, error) {
	s.version = legacyVersion
	r, err := s.first(ctx)
	if err != nil {
		return info{}, r, err
	}
	if r.ok() {
		i := s.legacyInfo(r)
		_, _ = s.call(ctx, initialized, nil)
		return i, r, nil
	}
	s.modern, s.version = true, modernVersion
	newest, err := s.call(ctx, discover, nil)
	if err != nil || !newest.ok() {
		return info{}, r, ctx.Err() // the first refusal says what is wrong
	}
	return s.modernInfo(newest, supported(newest)), newest, nil
}

func (s *session) first(ctx context.Context) (reply, error) {
	ctx, cancel := context.WithTimeout(ctx, startTime)
	defer cancel()
	body := s.message(initialize, nil)
	return s.pipe.call(ctx, s.next, initialize, body)
}

// local starts the server and reads what every client reads.
func (a *audit) local(ctx context.Context) {
	f, s := &a.facts, &a.facts.Server
	begin := a.c.now()
	p, err := start(ctx, a.c, *a.opts.Command)
	if err != nil {
		s.Reason, s.Problem = "not_started", check.Clean(err.Error(), 600)
		return
	}
	main := &session{c: a.c, name: ourName, pipe: p}
	waiting := func() {}
	if a.opts.Waiting != nil {
		waiting = a.opts.Waiting
	}
	timer := time.AfterFunc(quietTime, waiting)
	i, r, err := main.open(ctx)
	timer.Stop()
	f.Start.Done, f.Start.Took = err == nil, a.c.now().Sub(begin)
	switch {
	case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
		s.Reason, s.Problem = "not_started", fmt.Sprintf("no answer within %.0f minutes. Does this command start a server that talks over standard input and output? "+
			"For an HTTP server, start it yourself and run mcplibrary check http://localhost:PORT/mcp", startTime.Minutes())
	case err != nil:
		s.Reason, s.Problem = "not_started", problem(err)
	default:
		a.about(i)
		a.list(ctx, main, i, r, begin)
		if s.Listed {
			a.interfaces(ctx, main)
		}
	}
	if s.Listed {
		select {
		case <-p.exited:
			f.Start.Ended = true
		case <-time.After(200 * time.Millisecond): // a crash right after the answer takes a moment
		}
	}
	f.Start.Stopped = p.stop()
	f.Start.Noise, f.Start.Lines = p.noise, p.lines
	if !s.Listed {
		if p.strange != "" {
			s.Problem += ". It sent an answer with the id " + p.strange + ", but an answer has to carry the id of its question"
		}
		if len(p.noise) > 0 {
			s.Problem += ". These lines on its standard output are no messages, each has to be one JSON object in one line: " + strings.Join(p.noise, " | ")
		}
		if last := p.errors.last(); last != "" {
			s.Problem += ". It wrote: " + last
		}
	}
}
