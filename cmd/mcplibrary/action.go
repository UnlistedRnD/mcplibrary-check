package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/compare"
	"github.com/UnlistedRnD/mcplibrary-check/report"
	"github.com/UnlistedRnD/mcplibrary-check/run"
)

// site is the only address that gets a release, and the audience of the token that proves the repository.
const site = "https://www.mcplibrary.io"

// github is what the action needs from outside. A test replaces the client.
type github struct{ client *http.Client }

func (g github) send(ctx context.Context, method, address, token string, body, into any) error {
	var b io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		b = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, address, b)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "mcplibrary-check")
	client := g.client
	if client == nil {
		// A token never follows to another address.
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	answer, err := client.Do(r)
	if err != nil {
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err
		}
		return err
	}
	defer func() { _ = answer.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(answer.Body, 5<<20))
	if err != nil {
		return err
	}
	if answer.StatusCode >= 300 {
		var why struct {
			Message string `json:"message"`
			Error   struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &why)
		return fmt.Errorf("HTTP status %d %s", answer.StatusCode, check.Clean(why.Message+why.Error.Code, 200))
	}
	if into == nil {
		return nil
	}
	return json.Unmarshal(raw, into)
}

// event is what GitHub says about the run.
type event struct {
	Action  string `json:"action"`
	Release struct {
		Prerelease bool `json:"prerelease"`
	} `json:"release"`
	PullRequest *struct {
		Number int `json:"number"`
		Head   struct {
			Repo *struct {
				Name string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
	} `json:"pull_request"`
}

// action is the GitHub action: it reads its inputs from the environment, checks, and writes to the places GitHub shows.
func (p *program) action(ctx context.Context) error {
	var e event
	done := false
	err := p.act(ctx, &e, &done)
	if err != nil && !done {
		// Otherwise the good result of an earlier run stays in the pull request.
		why := p.hide(err.Error())
		if f := (failure{}); !errors.As(err, &f) || f.code == exitNoServer {
			// It holds what the server wrote, perhaps a password. GitHub blacks out the secrets of the repository only in the log.
			why = "The server could not be started, reached or tested. The details are in the log of the action."
		}
		text := report.Failed(why)
		if err := appendTo(p.getenv("GITHUB_STEP_SUMMARY"), text); err != nil {
			p.say("The summary was not written: %s", err)
		}
		p.tell(ctx, e, text)
	}
	return err
}

// act does the work of the action. done says that the result was shown.
func (p *program) act(ctx context.Context, e *event, done *bool) error {
	kind := p.getenv("GITHUB_EVENT_NAME")
	if p.getenv("GITHUB_ACTIONS") != "true" {
		return wrong("mcplibrary action only runs inside of GitHub Actions")
	}
	if kind == "pull_request_target" || kind == "workflow_run" {
		return wrong("The event %s gives the code of a stranger the secrets of this repository. Use pull_request", kind)
	}
	if b, err := os.ReadFile(p.getenv("GITHUB_EVENT_PATH")); err == nil {
		_ = json.Unmarshal(b, e)
	}
	p.secrets = append(p.secrets, p.getenv("INPUT_TOKEN"), p.getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
	if dir := p.getenv("INPUT_DIRECTORY"); dir != "" {
		if !filepath.IsLocal(dir) {
			return wrong("directory must be a folder of the repository")
		}
		p.dir = filepath.Join(p.dir, dir)
		if s, err := os.Stat(p.dir); err != nil || !s.IsDir() {
			return wrong("There is no folder %s in the repository", check.Clean(dir, 300))
		}
	}

	f := &flags{name: "check", format: "terminal", failOn: p.getenv("INPUT_FAIL_ON"), yes: true, send: names(p.getenv("INPUT_SEND"))}
	if f.failOn != "" && !slices.Contains(run.FailOn, f.failOn) {
		return wrong("fail-on can be %s", strings.Join(run.FailOn, ", "))
	}
	command, address := p.getenv("INPUT_RUN"), p.getenv("INPUT_URL")
	switch {
	case command != "" && address != "":
		return wrong("The action takes run or url, not both")
	case command != "":
		words, err := split(command)
		if err != nil {
			return err
		}
		f.target, f.command = words, true
	case address != "":
		f.target = []string{address}
	}
	if e.PullRequest != nil && e.PullRequest.Base.Ref != "" {
		if _, err := p.atRef(ctx, e.PullRequest.Base.Ref); err != nil {
			p.say("Nothing to compare with: %s", err)
		} else {
			f.against, f.branch = e.PullRequest.Base.Ref, true
		}
	}

	c, err := p.config()
	if err != nil {
		return err
	}
	if f.failOn != "" {
		c.FailOn = f.failOn
	}
	if address != "" { // the workflow names the address and hands over the sign-ins, so they are meant for it
		for _, l := range c.Logins {
			f.send = append(f.send, tokenOf(l))
		}
	}
	t, err := p.find(ctx, f, c.Env)
	if err != nil {
		return err
	}
	r, v, err := p.full(ctx, f, c, t)
	if err != nil {
		return err
	}
	if err := p.useBaseline(r); err != nil {
		return err
	}
	// GitHub looks for files from the top of the repository.
	folder := filepath.ToSlash(filepath.Clean(p.getenv("INPUT_DIRECTORY")))
	for i := range r.Findings {
		for n := range r.Findings[i].Items {
			if at := &r.Findings[i].Items[n]; at.File != "" {
				at.File = path.Join(folder, at.File)
			}
		}
	}
	if err := p.show(f, r, path.Join(folder, p.anywhere())); err != nil {
		return err
	}
	*done = true
	var text strings.Builder
	r.Public().Markdown(&text)
	p.tell(ctx, *e, text.String())
	if p.getenv("INPUT_PUBLISH") == "true" {
		if err := p.publish(ctx, kind, *e, v); err != nil {
			return wrong("The release was not sent: %s", err)
		}
	}
	if r.Exit != 0 {
		return failure{r.Exit, ""}
	}
	return nil
}

// tell writes the text into the pull request, if there is one of this repository.
func (p *program) tell(ctx context.Context, e event, text string) {
	token := p.getenv("INPUT_TOKEN")
	if e.PullRequest == nil || token == "" {
		return
	}
	if own := e.PullRequest.Head.Repo; own == nil || own.Name != p.getenv("GITHUB_REPOSITORY") {
		p.say("A pull request from another repository: the result is in the summary of this run, nothing is sent.")
	} else if err := p.comment(ctx, token, e.PullRequest.Number, text); err != nil {
		p.say("The comment was not written: %s. It needs the permission pull-requests: write", err)
	}
}

// show writes the result into the log, the summary and two files.
func (p *program) show(f *flags, r *report.Report, anywhere string) error {
	var log, summary, sarif, all bytes.Buffer
	if err := p.render(&log, f, r); err != nil {
		return err
	}
	r.Public().Markdown(&summary)
	if err := errors.Join(r.SARIF(&sarif, anywhere), r.JSON(&all)); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(p.out, log.String())
	if err := appendTo(p.getenv("GITHUB_STEP_SUMMARY"), summary.String()); err != nil {
		return err
	}
	for name, b := range map[string]*bytes.Buffer{"sarif": &sarif, "json": &all} {
		file := filepath.Join(cmp.Or(p.getenv("RUNNER_TEMP"), os.TempDir()), "mcplibrary."+name)
		if err := os.WriteFile(file, b.Bytes(), 0o600); err != nil {
			return err
		}
		if err := appendTo(p.getenv("GITHUB_OUTPUT"), name+"="+file+"\n"); err != nil {
			return err
		}
	}
	return nil
}

func appendTo(path, text string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // GitHub names the file
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

// comment writes the one comment of this pull request, or changes the one that is there.
func (p *program) comment(ctx context.Context, token string, number int, text string) error {
	api := cmp.Or(p.getenv("GITHUB_API_URL"), "https://api.github.com") + "/repos/" + p.getenv("GITHUB_REPOSITORY") + "/issues/"
	if len(text) > 60_000 { // GitHub takes 65,536 characters
		text = strings.ToValidUTF8(text[:60_000], "") + "\n"
	}
	body := map[string]string{"body": text}
	for page := 1; page <= 10; page++ {
		var comments []struct {
			ID   int64  `json:"id"`
			Body string `json:"body"`
			User struct {
				Type string `json:"type"`
			} `json:"user"`
		}
		if err := p.github.send(ctx, http.MethodGet, fmt.Sprintf("%s%d/comments?per_page=100&page=%d", api, number, page), token, nil, &comments); err != nil {
			return err
		}
		for _, c := range comments {
			if c.User.Type == "Bot" && strings.HasPrefix(c.Body, report.Mark) {
				return p.github.send(ctx, http.MethodPatch, fmt.Sprintf("%scomments/%d", api, c.ID), token, body, nil)
			}
		}
		if len(comments) < 100 {
			break
		}
	}
	return p.github.send(ctx, http.MethodPost, fmt.Sprintf("%s%d/comments", api, number), token, body, nil)
}

var tagVersion = regexp.MustCompile(`(?:^|[^0-9.])v?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?)$`)

// publish sends the tools of a release to the listing. GitHub signs which repository this is, so there is no password.
func (p *program) publish(ctx context.Context, kind string, e event, v *visit) error {
	released := kind == "release" && (e.Action == "published" || e.Action == "released")
	if !released && (kind != "push" || p.getenv("GITHUB_REF_TYPE") != "tag") {
		p.say("Nothing is sent, because this is no release and no tag.")
		return nil
	}
	s, err := v.snapshot(p.hider())
	if err != nil {
		return err
	}
	if m := tagVersion.FindStringSubmatch(p.getenv("GITHUB_REF_NAME")); m != nil {
		s.Version = m[1]
	}
	if s.Version == "" {
		return errors.New("neither the tag nor the server names a version")
	}
	if e.Release.Prerelease || strings.Contains(s.Version, "-") {
		p.say("Nothing is sent, because %s is no final version.", check.Clean(s.Version, 60))
		return nil
	}
	ask, secret := p.getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), p.getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if ask == "" || secret == "" {
		return errors.New("the job needs the permission id-token: write")
	}
	var signed struct {
		Value string `json:"value"`
	}
	if err := p.github.send(ctx, http.MethodGet, ask+"&audience="+url.QueryEscape(site), secret, nil, &signed); err != nil {
		return fmt.Errorf("GitHub gave no proof of the repository: %w", err)
	}
	p.secrets = append(p.secrets, signed.Value)
	body, err := release(s, p.folder())
	if err != nil {
		return err
	}
	if err := p.github.send(ctx, http.MethodPost, site+"/ci/releases", signed.Value, body, nil); err != nil {
		return err
	}
	p.say("Version %s with %d tools was sent to %s.", check.Clean(s.Version, 60), len(s.Tools), site)
	return nil
}

func release(s compare.Snapshot, folder string) (map[string]any, error) {
	tools, err := json.Marshal(s.Tools)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"version": s.Version, "tools": json.RawMessage(tools)}
	if folder != "" {
		body["folder"] = folder
	}
	return body, nil
}

// folder is where the server lies inside of its repository.
func (p *program) folder() string {
	root := p.getenv("GITHUB_WORKSPACE")
	rel, err := filepath.Rel(root, p.dir)
	if root == "" || err != nil || rel == "." || !filepath.IsLocal(rel) {
		return ""
	}
	return filepath.ToSlash(rel)
}

// split cuts a command into its words. Quotes keep words together; there is no shell.
func split(s string) (words []string, err error) {
	var word strings.Builder
	quote, open := rune(0), false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, open = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if open || word.Len() > 0 {
				words = append(words, word.String())
				word.Reset()
				open = false
			}
		default:
			word.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, wrong("run has a quote without an end")
	}
	if open || word.Len() > 0 {
		words = append(words, word.String())
	}
	if len(words) == 0 {
		return nil, wrong("run is empty")
	}
	return words, nil
}
