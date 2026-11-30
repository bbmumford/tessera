/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package tessera

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// attachManager is a Manager over store for the roots example.com and example.org, whose
// request partition is *partition (none when partition is nil).
func attachManager(t *testing.T, store SessionStore, partition *string, now time.Time) *Manager {
	t.Helper()
	cfg := Config{
		Store:      store,
		Domains:    StaticDomainResolver{Roots: []string{"example.com", "example.org"}},
		CookieName: "sid",
		Now:        func() time.Time { return now },
	}
	if partition != nil {
		cfg.PartitionFromContext = func(context.Context) string { return *partition }
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// attaches reports whether m attaches the session key names to a request to host.
func attaches(m *Manager, host, key string) bool {
	var got bool
	h := m.AttachSession(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, got = FromContext(r)
	}))
	r := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	r.Host = host
	r.AddCookie(&http.Cookie{Name: "sid", Value: key})
	h.ServeHTTP(httptest.NewRecorder(), r)
	return got
}

// AttachSession attaches a live session only where it belongs: its audience root is the
// request host's registrable root, its partition is the request's, it has the second factor
// it requires, and its provider and the Manager's application are among those its partition
// allowed (a Manager naming no application attaches no session restricted to applications).
// Every other session falls through unattached and untouched.
func TestAttachSessionRefusesASessionThatDoesNotBelongToTheRequest(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(10_000, 0)
	store := NewMemStore()
	partition := "acme"
	m := attachManager(t, store, &partition, now)
	base := Session{Subject: "u1", Partition: "acme", Provider: "google", AudienceRoot: "example.com"}
	mk := func(edit func(*Session)) string {
		s := base
		edit(&s)
		key, err := store.Create(ctx, &s)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	good := mk(func(*Session) {})
	if !attaches(m, "app.example.com", good) {
		t.Fatal("a session that belongs to the request was not attached")
	}
	for name, key := range map[string]string{
		"no audience root":             mk(func(s *Session) { s.AudienceRoot = "" }),
		"another root":                 mk(func(s *Session) { s.AudienceRoot = "example.org" }),
		"a second factor it lacks":     mk(func(s *Session) { s.RequireMFA = true }),
		"a provider not allowed":       mk(func(s *Session) { s.AllowedProviders = []string{"github"} }),
		"an application not allowed":   mk(func(s *Session) { s.AllowedApps = []string{"studio.example.com"} }),
		"no provider where restricted": mk(func(s *Session) { s.Provider = ""; s.AllowedProviders = []string{"google"} }),
	} {
		before, _ := store.Get(ctx, key)
		if attaches(m, "app.example.com", key) {
			t.Errorf("%s: the session was attached", name)
		}
		after, _ := store.Get(ctx, key)
		if !after.LastUsedAt.Equal(before.LastUsedAt) {
			t.Errorf("%s: a refused session was touched", name)
		}
	}
	for name, key := range map[string]string{
		"its second factor":       mk(func(s *Session) { s.RequireMFA = true; s.SecondFactor = true }),
		"an allowed provider":     mk(func(s *Session) { s.AllowedProviders = []string{"github", "GOOGLE"} }),
		"a root spelled with dot": mk(func(s *Session) { s.AudienceRoot = ".Example.com" }),
	} {
		if !attaches(m, "app.example.com", key) {
			t.Errorf("a session with %s was refused", name)
		}
	}
	if attaches(m, "app.example.org", good) {
		t.Fatal("a session was attached at a host of another root")
	}
	if attaches(m, "app.example.net", good) {
		t.Fatal("a session was attached at a host of no configured root")
	}
	partition = "globex"
	if attaches(m, "app.example.com", good) {
		t.Fatal("a session was attached to a request naming another partition")
	}
	partition = ""
	if attaches(m, "app.example.com", good) {
		t.Fatal("a session was attached to a request naming no partition")
	}
	if attaches(attachManager(t, store, nil, now), "app.example.com", good) {
		t.Fatal("a Manager with no partition resolver attached a session")
	}
}
