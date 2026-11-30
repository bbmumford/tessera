/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package tessera

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// admitRequest is a request to host carrying no cookie: AdmitSession reads only its host and
// its context.
func admitRequest(host string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	r.Host = host
	return r
}

// AdmitSession, with no Manager, refuses what Manager.Admit refuses for the same roots and
// application, names each refusal by the field it judged, skips the request-partition check
// only when the rule has no partition reader, and refuses everything under a rule with no
// cookie roots.
func TestAdmitSessionJudgesASessionWithoutAManager(t *testing.T) {
	rule := AdmitRule{Domains: StaticDomainResolver{Roots: []string{"example.com"}}, App: "app.example.com"}
	base := Session{Subject: "u1", Partition: "acme", Provider: "google", AudienceRoot: "example.com"}
	with := func(edit func(*Session)) *Session {
		s := base
		edit(&s)
		return &s
	}
	if err := AdmitSession(admitRequest("app.example.com"), &base, rule); err != nil {
		t.Fatalf("a session that belongs to the request was refused: %v", err)
	}
	for name, c := range map[string]struct {
		host string
		s    *Session
		want error
	}{
		"another root":           {"app.example.com", with(func(s *Session) { s.AudienceRoot = "example.org" }), ErrAudienceRoot},
		"no audience root":       {"app.example.com", with(func(s *Session) { s.AudienceRoot = "" }), ErrAudienceRoot},
		"a host of no root":      {"app.example.net", &base, ErrAudienceRoot},
		"no second factor":       {"app.example.com", with(func(s *Session) { s.RequireMFA = true }), ErrSecondFactorRequired},
		"a provider not allowed": {"app.example.com", with(func(s *Session) { s.AllowedProviders = []string{"github"} }), ErrProviderNotAllowed},
		"an app not allowed":     {"app.example.com", with(func(s *Session) { s.AllowedApps = []string{"studio.example.com"} }), ErrAppNotAllowed},
	} {
		if err := AdmitSession(admitRequest(c.host), c.s, rule); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	for name, s := range map[string]*Session{
		"its second factor":   with(func(s *Session) { s.RequireMFA = true; s.SecondFactor = true }),
		"an allowed app":      with(func(s *Session) { s.AllowedApps = []string{"APP.example.com"} }),
		"an allowed provider": with(func(s *Session) { s.AllowedProviders = []string{"google"} }),
	} {
		if err := AdmitSession(admitRequest("app.example.com"), s, rule); err != nil {
			t.Errorf("a session with %s was refused: %v", name, err)
		}
	}
	if err := AdmitSession(admitRequest("app.example.com"), &base, AdmitRule{App: rule.App}); !errors.Is(err, ErrAudienceRoot) {
		t.Errorf("a rule with no cookie roots: got %v, want ErrAudienceRoot", err)
	}
	if err := AdmitSession(nil, &base, rule); !errors.Is(err, ErrAudienceRoot) {
		t.Errorf("no request: got %v, want ErrAudienceRoot", err)
	}
	if err := AdmitSession(admitRequest("app.example.com"), nil, rule); !errors.Is(err, ErrAudienceRoot) {
		t.Errorf("no session: got %v, want ErrAudienceRoot", err)
	}
	partition := "globex"
	named := rule
	named.PartitionFromContext = func(context.Context) string { return partition }
	if err := AdmitSession(admitRequest("app.example.com"), &base, named); !errors.Is(err, ErrPartitionMismatch) {
		t.Errorf("a request naming another partition: got %v, want ErrPartitionMismatch", err)
	}
	partition = ""
	if err := AdmitSession(admitRequest("app.example.com"), &base, named); !errors.Is(err, ErrPartitionMismatch) {
		t.Errorf("a request naming no partition: got %v, want ErrPartitionMismatch", err)
	}
	partition = "acme"
	if err := AdmitSession(admitRequest("app.example.com"), &base, named); err != nil {
		t.Errorf("a request naming the session's partition was refused: %v", err)
	}
}
