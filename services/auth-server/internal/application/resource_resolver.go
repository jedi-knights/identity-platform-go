// Package application: RFC 8707 resource-indicator resolution (ADR-0030).
//
// The HTTP layer validates a `resource` parameter's syntax (domain.
// ParseResourceIndicators); this is the layer that decides whether this
// deployment will honour it and what audience the issued token ends up with.
// The allow-list is deployment configuration, which is why the decision lives
// here rather than in the handler.

package application

import (
	"fmt"
	"slices"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// ResourceResolver turns a validated `resource` request into the audience an
// issued token carries.
//
// Safe for concurrent use: both fields are read-only after construction.
type ResourceResolver struct {
	// allowed is the set of resource identifiers this deployment honours
	// (AUTH_RESOURCE_INDICATORS, falling back to AUTH_JWT_AUDIENCE — see
	// config.Config.AllowedResources). Empty means nothing is askable.
	allowed []string

	// fallback is the audience stamped on a token when the client asked for
	// no specific resource. RFC 8707 §2 explicitly permits an authorization
	// server to apply "a predefined default resource value"; for this
	// platform that default is AUTH_JWT_AUDIENCE, which is exactly the
	// behaviour every grant had before ADR-0030.
	fallback []string
}

// NewResourceResolver builds a resolver over the deployment's allow-list and
// default audience. Both may be empty: that describes a deployment which has
// not been told about any resource server, and every `resource` request then
// fails with invalid_target.
func NewResourceResolver(allowed, fallback []string) *ResourceResolver {
	return &ResourceResolver{allowed: allowed, fallback: fallback}
}

// Resolve validates a requested resource set against the deployment
// allow-list and returns the audience for the issued token.
//
// An empty request yields the fallback audience, preserving the pre-ADR-0030
// behaviour for every client that does not send the parameter. A requested
// value outside the allow-list is domain.ErrInvalidTarget, which the HTTP
// layer renders as RFC 8707's "invalid_target" with status 400.
//
// Used by the grants that mint from scratch — client_credentials,
// device_code, saml2_bearer — where there is no prior grant to narrow
// against. Grants redeeming a prior authorization use ResolveWithin.
func (r *ResourceResolver) Resolve(requested []string) ([]string, error) {
	if len(requested) == 0 {
		return r.fallback, nil
	}
	if err := r.checkAllowed(requested); err != nil {
		return nil, err
	}
	return requested, nil
}

// ResolveWithin resolves a resource request for a grant that redeems a prior
// authorization — authorization_code against the resources bound to the code,
// refresh_token against those recorded on the original grant.
//
// Narrowing runs first and the allow-list check second. The order matters:
// a resource this deployment allows but which was never part of *this* grant
// must still be rejected, because honouring it would let a client widen a
// code's or refresh token's audience at redemption time. Checking the
// allow-list first would accept it.
//
// When the prior grant bound no resources at all, there is nothing to narrow
// and the request resolves as if minting from scratch — which, for an absent
// parameter, means the deployment default.
func (r *ResourceResolver) ResolveWithin(granted, requested []string) ([]string, error) {
	if len(granted) == 0 {
		return r.Resolve(requested)
	}
	narrowed, err := domain.NarrowResources(granted, requested)
	if err != nil {
		return nil, err
	}
	if err := r.checkAllowed(narrowed); err != nil {
		return nil, err
	}
	return narrowed, nil
}

// checkAllowed reports whether every value is one this deployment honours.
//
// The loop is bounded by len(values), which the HTTP layer caps when it parses
// the form — a request cannot name an unbounded number of resources because
// the request body itself is size-capped at the token endpoint.
func (r *ResourceResolver) checkAllowed(values []string) error {
	for _, want := range values {
		if !slices.Contains(r.allowed, want) {
			return fmt.Errorf(
				"%w: resource %q is not a resource server this deployment knows about",
				domain.ErrInvalidTarget, want)
		}
	}
	return nil
}

// resolveGrantResources resolves a grant request's `resource` parameter when
// the strategy may not have a resolver wired.
//
// A nil resolver means this deployment never configured resource indicators.
// In that state an absent parameter is fine — it is exactly the pre-ADR-0030
// world — but a *present* one must be refused rather than ignored: silently
// dropping it would mint a token with the deployment-wide audience while the
// client believes it asked for something narrower, which is the confused
// deputy the parameter exists to prevent. Fail closed (OWASP A10).
func resolveGrantResources(r *ResourceResolver, requested []string) ([]string, error) {
	if r == nil {
		if len(requested) > 0 {
			return nil, fmt.Errorf(
				"%w: resource indicators are not enabled on this deployment",
				domain.ErrInvalidTarget)
		}
		return nil, nil
	}
	return r.Resolve(requested)
}

// resolveGrantResourcesWithin is resolveGrantResources for a grant redeeming a
// prior authorization. The nil-resolver rule is identical; see above.
func resolveGrantResourcesWithin(r *ResourceResolver, granted, requested []string) ([]string, error) {
	if r == nil {
		if len(requested) > 0 {
			return nil, fmt.Errorf(
				"%w: resource indicators are not enabled on this deployment",
				domain.ErrInvalidTarget)
		}
		return granted, nil
	}
	return r.ResolveWithin(granted, requested)
}
