/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package tessera

import (
	"context"
	"testing"
)

// Every session holds a proof secret the store chose, apart from any the caller
// sent and from every other session's, and both rotations replace it with the key.
func TestEverySessionHoldsItsOwnProofSecretReplacedAtRotation(t *testing.T) {
	ctx := context.Background()
	for name, store := range handleStores(t) {
		t.Run(name, func(t *testing.T) {
			a, err := store.Create(ctx, &Session{Subject: "u1", Partition: "acme", ProofSecret: "chosen-by-the-caller"})
			if err != nil {
				t.Fatal(err)
			}
			b, _ := store.Create(ctx, &Session{Subject: "u1", Partition: "acme"})
			sa, err := store.Get(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			sb, _ := store.Get(ctx, b)
			if len(sa.ProofSecret) != 43 || sa.ProofSecret == "chosen-by-the-caller" || sa.ProofSecret == sb.ProofSecret {
				t.Fatalf("secrets %q and %q; want two distinct store-chosen 32-byte secrets", sa.ProofSecret, sb.ProofSecret)
			}
			rotated, err := store.Rotate(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			sr, _ := store.Get(ctx, rotated)
			if sr.ProofSecret == "" || sr.ProofSecret == sa.ProofSecret {
				t.Fatalf("rotation kept secret %q", sr.ProofSecret)
			}
			handle, err := store.RotateByHandle(ctx, sb.Handle)
			if err != nil {
				t.Fatal(err)
			}
			sh, _ := store.GetByHandle(ctx, handle)
			if sh.ProofSecret == "" || sh.ProofSecret == sb.ProofSecret {
				t.Fatalf("rotation by handle kept secret %q", sh.ProofSecret)
			}
		})
	}
}
