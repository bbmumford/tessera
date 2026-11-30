/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package tessera

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

// A session records the registrable root its cookie is scoped to: the root the request's
// host falls within for a cookie mint, and the Manager's one allowed root for a session its
// creator sets the cookie of; a Manager allowing several roots creates no such session
// without being told which.
func TestAMintedSessionCarriesItsCookiesRegistrableRoot(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(10_000, 0)
	store := NewMemStore()
	partition := "acme"
	m := attachManager(t, store, &partition, now)
	r := reqTo("app.example.org")
	key, err := m.MintWith(httptest.NewRecorder(), r, AppSession{Subject: "u1", Provider: "google", Partition: "acme"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := store.Get(ctx, key); s == nil || s.AudienceRoot != "example.org" {
		t.Fatalf("the minted session's audience root is %+v, want example.org", s)
	}

	single := attachManager(t, store, &partition, now)
	single.domains = StaticDomainResolver{Roots: []string{".Example.com"}}
	key, _, err = single.CreateAppSession(ctx, "u1", "google", "", "", "", "acme", 3600)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := store.Get(ctx, key); s == nil || s.AudienceRoot != "example.com" {
		t.Fatalf("the created session's audience root is %+v, want example.com", s)
	}
	if key, _, err := m.CreateAppSession(ctx, "u1", "google", "", "", "", "acme", 3600); err == nil {
		t.Fatalf("a Manager allowing two roots created session %q with no root named", key)
	}
}
