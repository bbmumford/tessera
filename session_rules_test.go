/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package tessera

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

// policyFunc is a SessionPolicy over a function.
type policyFunc func(ctx context.Context, partition string) (SessionRules, error)

func (f policyFunc) SessionRules(ctx context.Context, partition string) (SessionRules, error) {
	return f(ctx, partition)
}

// rulesManager is a Manager over store for the one root example.com, at application app, whose
// sessions take their rules from policy and whose request partition is "acme".
func rulesManager(t *testing.T, store SessionStore, app string, policy SessionPolicy) *Manager {
	t.Helper()
	m, err := NewManager(Config{
		Store:                store,
		Domains:              StaticDomainResolver{Roots: []string{"example.com"}},
		CookieName:           "sid",
		PartitionFromContext: func(context.Context) string { return "acme" },
		App:                  app,
		Policy:               policy,
		Now:                  func() time.Time { return time.Unix(10_000, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Every creation stores the rules the session's partition sets, read for that partition, and
// a creation refuses, storing nothing, when the rules cannot be read or do not allow the
// sign-in's provider.
func TestCreationStoresThePartitionsRulesAndRefusesWhatTheyRefuse(t *testing.T) {
	ctx := context.Background()
	var asked []string
	rules := SessionRules{AllowedApps: []string{"app.example.com"}, AllowedProviders: []string{"google", "email"}, RequireMFA: true}
	policy := policyFunc(func(_ context.Context, partition string) (SessionRules, error) {
		asked = append(asked, partition)
		return rules, nil
	})
	store := NewMemStore()
	m := rulesManager(t, store, "app.example.com", policy)

	minted, err := m.MintWith(httptest.NewRecorder(), reqTo("app.example.com"), AppSession{Subject: "u1", Provider: "google", Partition: "acme"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	created, _, err := m.CreateSecondFactorAppSession(ctx, "u1", "email", "", "", "", "acme", 3600)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]string{"minted": minted, "created": created} {
		s, err := store.Get(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if s.AudienceRoot != "example.com" || !s.RequireMFA || len(s.AllowedApps) != 1 || s.AllowedApps[0] != "app.example.com" ||
			len(s.AllowedProviders) != 2 || s.AllowedProviders[1] != "email" {
			t.Errorf("the %s session carries %+v", name, s)
		}
	}
	if len(asked) != 2 || asked[0] != "acme" || asked[1] != "acme" {
		t.Fatalf("the policy was asked for %q, want acme twice", asked)
	}
	if !attaches(rulesManager(t, store, "app.example.com", nil), "app.example.com", created) {
		t.Fatal("a session holding its required second factor, at an allowed application, was refused")
	}
	if attaches(rulesManager(t, store, "app.example.com", nil), "app.example.com", minted) {
		t.Fatal("a session requiring a second factor it was not minted with was attached")
	}
	if attaches(rulesManager(t, store, "studio.example.com", nil), "studio.example.com", created) {
		t.Fatal("a session was attached at an application its partition did not allow")
	}

	before := len(store.byDigest)
	rec := httptest.NewRecorder()
	if _, err := m.MintWith(rec, reqTo("app.example.com"), AppSession{Subject: "u2", Provider: "github", Partition: "acme"}, nil); !errors.Is(err, ErrProviderNotAllowed) {
		t.Fatalf("a mint by a provider the rules refuse = %v, want ErrProviderNotAllowed", err)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("a refused mint set a cookie")
	}
	failing := rulesManager(t, store, "", policyFunc(func(context.Context, string) (SessionRules, error) {
		return SessionRules{}, errors.New("policy database unreachable")
	}))
	if _, _, err := failing.CreateAppSession(ctx, "u3", "google", "", "", "", "acme", 3600); err == nil {
		t.Fatal("a creation whose rules could not be read succeeded")
	}
	if _, err := failing.MintWith(httptest.NewRecorder(), reqTo("app.example.com"), AppSession{Subject: "u3", Provider: "google", Partition: "acme"}, nil); err == nil {
		t.Fatal("a mint whose rules could not be read succeeded")
	}
	if _, _, err := m.CreateAppSessionWith(ctx, AppSession{Subject: "u4", Provider: "google", Partition: "acme", AudienceRoot: "example.org"}); !errors.Is(err, ErrAudienceRoot) {
		t.Fatalf("a creation naming a root the Manager does not allow = %v, want ErrAudienceRoot", err)
	}
	if after := len(store.byDigest); after != before {
		t.Fatalf("refused creations stored %d sessions", after-before)
	}
}
