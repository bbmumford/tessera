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

// A session minted by CreateNativeAppSession is stored and read back with
// Native set and SecondFactor unset, sessions minted by CreateAppSession and
// CreateSecondFactorAppSession without Native, and a rotation keeps the value
// the row was created with.
func TestNativeIsStoredAtCreationAndKeptByRotate(t *testing.T) {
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

	native, _, err := m.CreateNativeAppSession(ctx, "u1", "email", "", "", "", "acme", 0)
	if err != nil {
		t.Fatalf("CreateNativeAppSession: %v", err)
	}
	plain, _, err := m.CreateAppSession(ctx, "u1", "email", "", "", "", "acme", 0)
	if err != nil {
		t.Fatalf("CreateAppSession: %v", err)
	}
	factored, _, err := m.CreateSecondFactorAppSession(ctx, "u1", "email", "", "", "", "acme", 0)
	if err != nil {
		t.Fatalf("CreateSecondFactorAppSession: %v", err)
	}
	for id, want := range map[string][2]bool{native: {true, false}, plain: {false, false}, factored: {false, true}} {
		got, err := store.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.Native != want[0] || got.SecondFactor != want[1] {
			t.Fatalf("Native, SecondFactor = %v, %v; want %v, %v", got.Native, got.SecondFactor, want[0], want[1])
		}
	}

	rotated, err := store.Rotate(ctx, native)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	got, err := store.Get(ctx, rotated)
	if err != nil || !got.Native {
		t.Fatalf("after Rotate: Native = %v, %v; want true", got != nil && got.Native, err)
	}
}
