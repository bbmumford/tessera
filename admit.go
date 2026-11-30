/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package tessera

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Admit judges whether s may be attached to r, the rule AttachSession applies once a session
// is found, live and not native: AdmitSession with this Manager's DomainResolver, Config.App
// and Config.PartitionFromContext. A Manager always judges the request's partition, so one
// built with no PartitionFromContext admits no session. Its consumers are AttachSession and
// any reader of a session this Manager's store holds that serves an HTTP request and must
// apply the same rule.
func (m *Manager) Admit(r *http.Request, s *Session) error {
	return AdmitSession(r, s, AdmitRule{Domains: m.domains, App: m.app, PartitionFromContext: m.partition})
}

// AdmitRule is what AdmitSession judges a session against. Domains is the reader's own
// cookie roots and App the application it serves, in the spelling SessionRules.AllowedApps
// names. PartitionFromContext answers the partition the request names; nil skips that check,
// for a reader whose request names no partition apart from the session's own (a cookie reader
// whose proved partition is the session record's).
type AdmitRule struct {
	Domains              DomainResolver
	App                  string
	PartitionFromContext func(context.Context) string
}

// AdmitSession judges whether s may be used for r under rule. It answers nil, or the first
// refusal of:
//   - ErrAudienceRoot: rule.Domains is nil, or s.AudienceRoot is empty or is not the
//     registrable root rule.Domains answers for r's host, or it answers none;
//   - ErrPartitionMismatch: rule.PartitionFromContext is set and answers an empty partition
//     or one other than s.Partition;
//   - ErrSecondFactorRequired: s.RequireMFA is set and s.SecondFactor is not;
//   - ErrProviderNotAllowed: s.AllowedProviders is non-empty and does not hold s.Provider;
//   - ErrAppNotAllowed: s.AllowedApps is non-empty and does not hold rule.App.
//
// Each refusal fails closed: a session that cannot be shown to belong to the request is not
// used. Its consumers are Manager.Admit and the cookie readers that hold a session read from
// a store and no Manager, which must stop accepting a session at the same instant the
// Manager's AttachSession does.
func AdmitSession(r *http.Request, s *Session, rule AdmitRule) error {
	if r == nil || s == nil || rule.Domains == nil {
		return ErrAudienceRoot
	}
	root, err := rule.Domains.RootDomainForHost(r.Host)
	if err != nil || !sameRoot(root, s.AudienceRoot) {
		return ErrAudienceRoot
	}
	if rule.PartitionFromContext != nil {
		if p := rule.PartitionFromContext(r.Context()); p == "" || p != s.Partition {
			return ErrPartitionMismatch
		}
	}
	if s.RequireMFA && !s.SecondFactor {
		return ErrSecondFactorRequired
	}
	if len(s.AllowedProviders) > 0 && !holds(s.AllowedProviders, s.Provider) {
		return ErrProviderNotAllowed
	}
	if len(s.AllowedApps) > 0 && !holds(s.AllowedApps, rule.App) {
		return ErrAppNotAllowed
	}
	return nil
}

// rules answers the SessionRules a session minted into partition with provider carries:
// Config.Policy's answer, or none when no policy is configured. A failed read, and a
// provider the answer's AllowedProviders does not hold, refuse the creation, because a
// session minted against rules nobody could read, or by a provider they refuse, would be one
// Admit refuses or one the partition never allowed.
func (m *Manager) rules(ctx context.Context, partition, provider string) (SessionRules, error) {
	if m.policy == nil {
		return SessionRules{}, nil
	}
	r, err := m.policy.SessionRules(ctx, partition)
	if err != nil {
		return SessionRules{}, fmt.Errorf("tessera: read the partition's session rules: %w", err)
	}
	if len(r.AllowedProviders) > 0 && !holds(r.AllowedProviders, provider) {
		return SessionRules{}, ErrProviderNotAllowed
	}
	return r, nil
}

// rootCovering answers the allowed root a cookie domain falls within (the longest, when roots
// nest), without a leading dot: the AudienceRoot of a session whose cookie is set on domain.
func (m *Manager) rootCovering(domain string) (string, error) {
	d := normalRoot(domain)
	allowed, err := m.domains.AllowedRoots()
	if err != nil {
		return "", fmt.Errorf("tessera: allowed roots: %w", err)
	}
	var best string
	for _, a := range allowed {
		root := normalRoot(a)
		if root != "" && (d == root || strings.HasSuffix(d, "."+root)) && len(root) > len(best) {
			best = root
		}
	}
	if best == "" {
		return "", fmt.Errorf("%w: cookie domain %q is within no allowed root", ErrAudienceRoot, domain)
	}
	return best, nil
}

// appAudienceRoot answers the AudienceRoot of a session created with no request: want when it
// is one of the allowed roots, or the only allowed root when want is empty.
func (m *Manager) appAudienceRoot(want string) (string, error) {
	allowed, err := m.domains.AllowedRoots()
	if err != nil {
		return "", fmt.Errorf("tessera: allowed roots: %w", err)
	}
	var roots []string
	for _, a := range allowed {
		if r := normalRoot(a); r != "" {
			roots = append(roots, r)
		}
	}
	if w := normalRoot(want); w != "" {
		for _, r := range roots {
			if r == w {
				return r, nil
			}
		}
		return "", fmt.Errorf("%w: %q is not an allowed root", ErrAudienceRoot, want)
	}
	if len(roots) != 1 {
		return "", errors.New("tessera: a session created without a request names no audience root, and the Manager does not allow exactly one")
	}
	return roots[0], nil
}

// normalRoot is a domain lower-cased with surrounding space and a leading dot taken off.
func normalRoot(d string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "."))
}

// sameRoot reports whether two roots name the same domain once normalised; an empty one
// matches nothing.
func sameRoot(a, b string) bool {
	a, b = normalRoot(a), normalRoot(b)
	return a != "" && a == b
}

// holds reports whether list holds want, compared case-insensitively; an empty want is held
// by no list.
func holds(list []string, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return false
	}
	for _, v := range list {
		if strings.ToLower(strings.TrimSpace(v)) == want {
			return true
		}
	}
	return false
}
