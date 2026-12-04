// Package clientregistry implements the auth-server's outbound ports by delegating
// to client-registry-service over HTTP. This is the production adapter; the in-memory
// adapter in adapters/outbound/memory is used for local development without the full stack.
package clientregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// validateRequest is the payload for POST /clients/validate.
type validateRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// validateResponse is the response from POST /clients/validate.
type validateResponse struct {
	Valid bool `json:"valid"`
}

// getClientResponse mirrors client-registry-service's domain.GetClientResponse.
type getClientResponse struct {
	ClientID          string   `json:"client_id"`
	Name              string   `json:"name"`
	ClientType        string   `json:"client_type"`
	ActorType         string   `json:"actor_type"`
	Scopes            []string `json:"scopes"`
	RedirectURIs      []string `json:"redirect_uris"`
	GrantTypes        []string `json:"grant_types"`
	Active            bool     `json:"active"`
	JWKSURI           string   `json:"jwks_uri,omitempty"`
	TrustedIssuerCert string   `json:"trusted_issuer_cert,omitempty"`
}

// ClientAuthenticator implements ports.ClientAuthenticator by calling
// client-registry-service. Credential validation and metadata retrieval
// are two separate calls so that the client secret is never returned over the wire.
type ClientAuthenticator struct {
	baseURL    string
	httpClient *http.Client
}

// NewClientAuthenticator returns a ClientAuthenticator that calls the given base URL.
func NewClientAuthenticator(baseURL string, httpClient *http.Client) *ClientAuthenticator {
	return &ClientAuthenticator{baseURL: baseURL, httpClient: httpClient}
}

// lookupResult carries the outcome of the metadata lookup run alongside
// credential validation.
type lookupResult struct {
	client *domain.Client
	err    error
}

// Authenticate validates credentials via POST /clients/validate and fetches
// metadata via GET /clients/{id} concurrently, saving one registry round trip
// per token request. The client secret is never part of the metadata call, so
// running it early leaks nothing; the metadata is discarded unless validation
// succeeds.
//
// Precedence matches the former sequential flow: a credential rejection (or
// registry failure during validation) is always returned in preference to any
// metadata outcome, so an unauthenticated caller cannot learn whether a client
// id exists. A rejection cancels the in-flight lookup.
// Returns apperrors.ErrCodeUnauthorized if credentials are invalid.
func (a *ClientAuthenticator) Authenticate(ctx context.Context, clientID, clientSecret string) (*domain.Client, error) {
	lookupCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Buffered so the goroutine can always deliver and exit, even when
	// Authenticate returns early on a validation failure.
	lookup := make(chan lookupResult, 1)
	go func() {
		c, err := a.getClient(lookupCtx, clientID)
		lookup <- lookupResult{client: c, err: err}
	}()

	if err := a.validate(ctx, clientID, clientSecret); err != nil {
		return nil, err
	}
	res := <-lookup
	return res.client, res.err
}

// Lookup returns client metadata via GET /clients/{id} without presenting any
// credential. Used by /oauth/authorize, where the request is initiated by the
// user-agent and no client secret is available.
func (a *ClientAuthenticator) Lookup(ctx context.Context, clientID string) (*domain.Client, error) {
	return a.getClient(ctx, clientID)
}

func (a *ClientAuthenticator) validate(ctx context.Context, clientID, clientSecret string) (retErr error) {
	body, err := json.Marshal(validateRequest{ClientID: clientID, ClientSecret: clientSecret})
	if err != nil {
		return apperrors.Wrap(apperrors.ErrCodeInternal, "marshalling validate request", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/clients/validate", bytes.NewReader(body))
	if err != nil {
		return apperrors.Wrap(apperrors.ErrCodeInternal, "building validate request", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return apperrors.Wrap(apperrors.ErrCodeInternal, "client-registry-service unavailable", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil && retErr == nil {
			retErr = apperrors.Wrap(apperrors.ErrCodeInternal, "closing validate response body", err)
		}
	}()

	return parseValidateResponse(resp)
}

// parseValidateResponse checks the status code and returns an error when the
// credentials are rejected. Extracted from validate to keep its cyclomatic
// complexity within bounds.
//
// The contract with client-registry-service is:
//   - 200 OK → credentials accepted
//   - 401 Unauthorized → credentials rejected (known rejection, not a server failure)
//   - anything else → infrastructure error
//
// For backward compatibility with older versions of client-registry-service that
// return 200 with {"valid":false}, the response body is also checked when the
// status is 200.
func parseValidateResponse(resp *http.Response) error {
	if resp.StatusCode == http.StatusUnauthorized {
		return apperrors.New(apperrors.ErrCodeUnauthorized, "client authentication failed")
	}
	if resp.StatusCode != http.StatusOK {
		return apperrors.New(apperrors.ErrCodeInternal, fmt.Sprintf("client-registry-service returned %d", resp.StatusCode))
	}
	var result validateResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return apperrors.Wrap(apperrors.ErrCodeInternal, "decoding validate response", err)
	}
	if !result.Valid {
		return apperrors.New(apperrors.ErrCodeUnauthorized, "client authentication failed")
	}
	return nil
}

// clientURL builds the absolute URL for GET /clients/{id}, confining clientID
// to exactly one path segment.
//
// Plain concatenation is safe only for today's generated hex identifiers. The
// moment an identifier can contain a separator — which is exactly what a
// Client Identifier URL is (ADR-0032) — concatenation stops producing the
// route it reads like: "abc?active=false" becomes a query string on
// /clients/abc, and "../clients/validate" addresses a different registry
// route altogether. Escaping the segment is what makes the identifier opaque
// to the path.
//
// Path carries the decoded form and RawPath the encoded one, which is what
// lets url.URL.String emit the escaped segment; any path prefix on baseURL is
// preserved, as string concatenation did.
func (a *ClientAuthenticator) clientURL(clientID string) (string, error) {
	base, err := url.Parse(a.baseURL)
	if err != nil {
		return "", apperrors.Wrap(apperrors.ErrCodeInternal, "parsing client-registry base URL", err)
	}
	prefix := strings.TrimSuffix(base.Path, "/")
	escapedPrefix := strings.TrimSuffix(base.EscapedPath(), "/")
	base.Path = prefix + "/clients/" + clientID
	base.RawPath = escapedPrefix + "/clients/" + url.PathEscape(clientID)
	return base.String(), nil
}

func (a *ClientAuthenticator) getClient(ctx context.Context, clientID string) (_ *domain.Client, retErr error) {
	rawURL, err := a.clientURL(clientID)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "building get-client request", err)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "client-registry-service unavailable", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil && retErr == nil {
			retErr = apperrors.Wrap(apperrors.ErrCodeInternal, "closing get-client response body", err)
		}
	}()

	return parseClientResponse(resp)
}

// parseClientResponse checks the status code, decodes the client metadata, and
// maps it to a domain.Client. Extracted from getClient to keep its cyclomatic
// complexity within bounds.
func parseClientResponse(resp *http.Response) (*domain.Client, error) {
	if resp.StatusCode == http.StatusNotFound {
		return nil, apperrors.New(apperrors.ErrCodeNotFound, "client not found")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, apperrors.New(apperrors.ErrCodeInternal, fmt.Sprintf("client-registry-service returned %d", resp.StatusCode))
	}
	var cr getClientResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "decoding client response", err)
	}
	return toClient(&cr), nil
}

// toClient maps a client-registry response to auth-server's domain.Client.
// The Secret field is intentionally empty: credentials were already validated
// by the validate call; the domain.Client here carries only metadata.
func toClient(cr *getClientResponse) *domain.Client {
	grantTypes := make([]domain.GrantType, len(cr.GrantTypes))
	for i, gt := range cr.GrantTypes {
		grantTypes[i] = domain.GrantType(gt)
	}
	return &domain.Client{
		ID:                cr.ClientID,
		Name:              cr.Name,
		Type:              domain.ClientType(cr.ClientType),
		ActorType:         domain.ActorType(cr.ActorType),
		Scopes:            cr.Scopes,
		RedirectURIs:      cr.RedirectURIs,
		GrantTypes:        grantTypes,
		JWKSURI:           cr.JWKSURI,
		TrustedIssuerCert: cr.TrustedIssuerCert,
	}
}
