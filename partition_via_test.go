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

	_ "modernc.org/sqlite"
)

// A session minted by CreateAppSessionWith, or by MintWith with its cookie, is
// stored and read back with the PartitionVia its creator named, alongside the
// creation marks; the other CreateAppSession variants name none; a rotation
// keeps the row's value. The same holds over the MemStore.
func TestPartitionViaIsStoredAtCreationAndKeptByRotate(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1000, 0)
	for name, store := range map[string]LocalSessionStore{"sql": newSQLStore(t, now), "mem": NewMemStore()} {
		m, err := NewManager(Config{
			Store:                store,
			Domains:              StaticDomainResolver{Roots: []string{"example.com"}},
			CookieName:           "orbtr_session",
			PartitionFromContext: func(context.Context) string { return "acme" },
			Now:                  func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("%s: NewManager: %v", name, err)
		}
		with, _, err := m.CreateAppSessionWith(ctx, AppSession{Subject: "u1", Provider: "email", Partition: "acme", PartitionVia: "lastUsed", SecondFactor: true})
		if err != nil {
			t.Fatalf("%s: CreateAppSessionWith: %v", name, err)
		}
		without, _, err := m.CreateAppSession(ctx, "u1", "email", "", "", "", "acme", 0)
		if err != nil {
			t.Fatalf("%s: CreateAppSession: %v", name, err)
		}
		for id, want := range map[string]string{with: "lastUsed", without: ""} {
			got, err := store.Get(ctx, id)
			if err != nil {
				t.Fatalf("%s: Get: %v", name, err)
			}
			if got.PartitionVia != want || got.SecondFactor != (want != "") {
				t.Fatalf("%s: PartitionVia %q, SecondFactor %v; want %q, %v", name, got.PartitionVia, got.SecondFactor, want, want != "")
			}
		}
		cookie, err := m.MintWith(httptest.NewRecorder(), httptest.NewRequest("GET", "https://app.example.com/", nil),
			AppSession{Subject: "u1", Provider: "google", Partition: "acme", PartitionVia: "hint"}, nil)
		if err != nil {
			t.Fatalf("%s: MintWith: %v", name, err)
		}
		if got, err := store.Get(ctx, cookie); err != nil || got.PartitionVia != "hint" {
			t.Fatalf("%s: a cookie session: %+v, %v; want PartitionVia hint", name, got, err)
		}
		rotated, err := store.Rotate(ctx, with)
		if err != nil {
			t.Fatalf("%s: Rotate: %v", name, err)
		}
		got, err := store.Get(ctx, rotated)
		if err != nil || got.PartitionVia != "lastUsed" {
			t.Fatalf("%s: after Rotate: %+v, %v; want PartitionVia lastUsed", name, got, err)
		}
	}
}
