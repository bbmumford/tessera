/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package tessera

import (
	"context"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// A session minted by CreateSecondFactorAppSession is stored and read back with
// SecondFactor set, one minted by CreateAppSession without it, and a rotation
// keeps the value the row was created with.
func TestSecondFactorIsStoredAtCreationAndKeptByRotate(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1000, 0)
	store := newSQLStore(t, now)
	m, err := NewManager(Config{
		Store:                store,
		Domains:              StaticDomainResolver{Roots: []string{"example.com"}},
		CookieName:           "orbtr_session",
		PartitionFromContext: func(context.Context) string { return "acme" },
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	with, _, err := m.CreateSecondFactorAppSession(ctx, "u1", "email", "", "", "", "acme", 0)
	if err != nil {
		t.Fatalf("CreateSecondFactorAppSession: %v", err)
	}
	without, _, err := m.CreateAppSession(ctx, "u1", "email", "", "", "", "acme", 0)
	if err != nil {
		t.Fatalf("CreateAppSession: %v", err)
	}
	for id, want := range map[string]bool{with: true, without: false} {
		got, err := store.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.SecondFactor != want {
			t.Fatalf("SecondFactor = %v, want %v", got.SecondFactor, want)
		}
	}

	rotated, err := store.Rotate(ctx, with)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	got, err := store.Get(ctx, rotated)
	if err != nil || !got.SecondFactor {
		t.Fatalf("after Rotate: SecondFactor = %v, %v; want true", got != nil && got.SecondFactor, err)
	}
}
