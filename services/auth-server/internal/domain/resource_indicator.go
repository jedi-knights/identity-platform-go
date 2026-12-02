// Package domain: RFC 8707 resource indicators (ADR-0030).
//
// A resource indicator names the protected resource an access token is
// intended for. The authorization server audience-restricts the issued
// token to it (RFC 8707 §2), so a token minted for one API is inert at
// another — the structural defence against the confused deputy.
//
// This file holds the pure syntax rules and the narrowing algebra. The
// allow-list a request is checked against is deployment configuration
// and therefore lives in the application layer, not here.

package domain

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// ErrInvalidTarget is the sentinel behind every RFC 8707 §2 / RFC 8693
// §2.2.2 "invalid_target" rejection: a resource indicator that is
// syntactically malformed, not recognised by this deployment, or outside
// the set already granted. The HTTP layer maps it to the OAuth
// "invalid_target" error code with status 400.
//
// Callers distinguish it with errors.Is; the wrapped message names the
// offending value so a misconfigured client can be triaged from logs.
var ErrInvalidTarget = errors.New("invalid_target")

// ParseResourceIndicators validates and normalises the raw `resource`
// parameter values from a request, enforcing RFC 8707 §2's syntax rules:
//
//   - Each value MUST be an absolute URI (RFC 3986 §4.3) — a scheme is
//     required, so a bare host or a relative path is rejected.
//   - Each value MUST NOT carry a fragment component. RFC 8707 §2 is
//     explicit; the same rule client-registry-service already applies to
//     redirect_uris.
//   - A query component is permitted. §2 allows it while noting it SHOULD
//     generally be avoided, so this is a deliberate non-rejection.
//
// Values are returned in first-seen order with exact duplicates removed —
// a client naming the same API twice is not an error, it is redundant.
//
// An empty or all-empty input returns (nil, nil): the parameter was absent,
// which RFC 8707 §2 permits and which this platform answers with the
// deployment-wide default audience. Callers MUST therefore distinguish a
// nil result (not requested) from a non-empty one (requested), and never
// treat nil as "no resources permitted".
//
// Note the deliberate omissions: the scheme is not required to be https,
// and the authority is not checked against anything. The dev fallback
// (ADR-0004) serves resource servers on http://localhost, the same reason
// validateRedirectURI carries an allowLocalhost flag, and membership is
// the allow-list's job rather than the parser's.
func ParseResourceIndicators(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			// An explicitly empty resource= is a malformed request rather
			// than an absent one: the client sent the parameter and left
			// it blank, which names no API at all.
			return nil, fmt.Errorf("%w: resource must not be empty", ErrInvalidTarget)
		}
		if err := validateResourceIndicator(raw); err != nil {
			return nil, err
		}
		if !slices.Contains(out, raw) {
			out = append(out, raw)
		}
	}
	// Postcondition: every returned value passed validateResourceIndicator
	// and the slice is duplicate-free, so downstream narrowing can compare
	// by string equality alone.
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// validateResourceIndicator applies RFC 8707 §2's syntax rules to one value.
func validateResourceIndicator(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: resource %q is not a valid URI", ErrInvalidTarget, raw)
	}
	if !u.IsAbs() {
		return fmt.Errorf("%w: resource %q is not an absolute URI", ErrInvalidTarget, raw)
	}
	// url.Parse reports a trailing "#" as an empty but present fragment via
	// RawFragment/Fragment both being "", so check the raw string too —
	// "https://api.example.com/#" is a fragment component per RFC 3986 even
	// though the fragment itself is empty.
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: resource %q must not include a fragment", ErrInvalidTarget, raw)
	}
	return nil
}

// NarrowResources resolves the resources an issued token should be
// audience-restricted to, given what a grant already carries (granted) and
// what the current request asked for (requested).
//
// The algebra matches how scope narrowing already works on the refresh and
// authorization-code paths:
//
//   - requested empty  -> the full granted set is inherited.
//   - requested subset -> exactly the requested values.
//   - anything else    -> ErrInvalidTarget naming the first value that was
//     not part of the original grant.
//
// granted empty with requested non-empty is also ErrInvalidTarget: a grant
// that bound no resource cannot be narrowed to one at redemption, because
// the resource was never authorized in the first place. This is what stops
// a client from widening a code's audience at the token endpoint.
func NarrowResources(granted, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return granted, nil
	}
	for _, want := range requested {
		if !slices.Contains(granted, want) {
			return nil, fmt.Errorf(
				"%w: resource %q was not part of the original grant", ErrInvalidTarget, want)
		}
	}
	return requested, nil
}
