package main

import (
	"context"
	"encoding/json"

	"github.com/zalando/go-keyring"

	"github.com/UnlistedRnD/mcplibrary-check/collect"
	"github.com/UnlistedRnD/mcplibrary-check/connect"
)

// keychain keeps a sign-in between two runs. There is no file for it.
type keychain interface {
	get(endpoint string) (string, error)
	set(endpoint, value string) error
}

type system struct{}

const service = "mcplibrary"

func (system) get(endpoint string) (string, error) { return keyring.Get(service, endpoint) }
func (system) set(endpoint, value string) error    { return keyring.Set(service, endpoint, value) }

func (p *program) keep(l *connect.Login) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return p.keys.set(l.Endpoint, string(b))
}

// kept returns a fresh token of the kept sign-in, or nothing.
func (p *program) kept(ctx context.Context, endpoint string) string {
	s, err := p.keys.get(endpoint)
	if err != nil {
		return ""
	}
	var l connect.Login
	if json.Unmarshal([]byte(s), &l) != nil || l.Endpoint != endpoint {
		return ""
	}
	p.secrets = append(p.secrets, l.Secrets()...)
	if l.Refresh == "" {
		return l.Token
	}
	opts := p.options
	opts.AllowLocal = true
	next, err := l.Renew(ctx, collect.NewWeb(endpoint, opts))
	if err != nil {
		p.say("The kept sign-in does not work any more (%s). Run mcplibrary connect --keep-login again.", err)
		return ""
	}
	p.secrets = append(p.secrets, next.Secrets()...)
	if err := p.keep(next); err != nil {
		p.say("The keychain did not take the new sign-in: %s", err)
	}
	return next.Token
}
