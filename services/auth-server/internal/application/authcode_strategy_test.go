package application_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/application"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// stubCodeRepo serves a single canned code on Consume; after the first
// consume it returns ErrAuthorizationCodeNotFound. Save records calls for
// inspection.
type stubCodeRepo struct {
	mu       sync.Mutex
	code     *domain.AuthorizationCode
	consumed bool
}

func (r *stubCodeRepo) Save(_ context.Context, code *domain.AuthorizationCode) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.code = code
	r.consumed = false
	return nil
}

func (r *stubCodeRepo) Consume(_ context.Context, raw string) (*domain.AuthorizationCode, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.code == nil || r.code.Code != raw || r.consumed {
		return nil, domain.ErrAuthorizationCodeNotFound
	}
	r.consumed = true
	return r.code, nil
}

// s256 computes the base64url-no-padding SHA-256 hash of v — what a real
// PKCE client would store as code_challenge given a particular verifier.
func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

const (
	testVerifier = "verifier-43-chars-or-more-rfc7636-section-4-1-1"
	testCode     = "test-code-abcdef"
	testRedirect = "https://rp.example.com/cb"
)

// authCodeFixtures stamps a complete strategy + repos + client for use in
// happy-path and per-failure tests. Tests that need to mutate one input
// take the returned struct and reassign the relevant field on req before
// calling Handle.
type authCodeFixtures struct {
	strategy         *application.AuthorizationCodeStrategy
	clientAuth       *mockClientAuthenticator
	codeRepo         *stubCodeRepo
	tokenRepo        *mockTokenRepo
	refreshTokenRepo *mockRefreshTokenRepo
	req              domain.GrantRequest
}

func newAuthCodeFixtures(t *testing.T) *authCodeFixtures {
	t.Helper()
	clientAuth := newMockClientAuthenticator()
	clientAuth.clients["client-conf"] = &domain.Client{
		ID:           "client-conf",
		Secret:       "secret-123",
		Type:         domain.ClientTypeConfidential,
		Scopes:       []string{"openid", "email", "read"},
		RedirectURIs: []string{testRedirect},
		GrantTypes:   []domain.GrantType{domain.GrantTypeAuthorizationCode},
	}
	codeRepo := &stubCodeRepo{}
	if err := codeRepo.Save(context.Background(), &domain.AuthorizationCode{
		Code:                testCode,
		ClientID:            "client-conf",
		Subject:             "user-1",
		RedirectURI:         testRedirect,
		Scopes:              []string{"openid", "email"},
		CodeChallenge:       s256(testVerifier),
		CodeChallengeMethod: "S256",
		IssuedAt:            time.Now(),
		ExpiresAt:           time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("seed Save: %v", err)
	}
	tokenRepo := newMockTokenRepo()
	refreshTokenRepo := newMockRefreshTokenRepo()
	strategy := application.NewAuthorizationCodeStrategy(
		clientAuth, codeRepo, tokenRepo, refreshTokenRepo, &mockTokenGen{}, nil, nil, nil, time.Hour, 7*24*time.Hour, 5*time.Minute, nil,
	)
	return &authCodeFixtures{
		strategy:         strategy,
		clientAuth:       clientAuth,
		codeRepo:         codeRepo,
		tokenRepo:        tokenRepo,
		refreshTokenRepo: refreshTokenRepo,
		req: domain.GrantRequest{
			GrantType:    domain.GrantTypeAuthorizationCode,
			ClientID:     "client-conf",
			ClientSecret: "secret-123",
			Code:         testCode,
			CodeVerifier: testVerifier,
			RedirectURI:  testRedirect,
		},
	}
}

func TestAuthorizationCodeStrategy_Handle_HappyPath(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)

	// Act
	resp, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if resp.AccessToken == "" {
		t.Error("AccessToken is empty")
	}
	if resp.RefreshToken == "" {
		t.Error("RefreshToken is empty")
	}
	if len(f.tokenRepo.tokens) != 1 {
		t.Errorf("got %d tokens saved, want 1", len(f.tokenRepo.tokens))
	}
}

// TestAuthorizationCodeStrategy_Handle_StampsDPoPJKTAndTokenType covers
// RFC 9449 (ADR-0025): when the HTTP layer already validated a DPoP proof
// and populated req.DPoPJKT, the issued token must carry that thumbprint
// and be typed "DPoP" instead of "Bearer" — both on the stored domain.Token
// and on the wire response.
func TestAuthorizationCodeStrategy_Handle_StampsDPoPJKTAndTokenType(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	f.req.DPoPJKT = "test-jkt-value"

	// Act
	resp, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if resp.TokenType != string(domain.TokenTypeDPoP) {
		t.Errorf("response token_type = %q, want %q", resp.TokenType, domain.TokenTypeDPoP)
	}
	saved, ok := f.tokenRepo.tokens[resp.AccessToken]
	if !ok {
		t.Fatal("access token was not saved")
	}
	if saved.JKT != "test-jkt-value" {
		t.Errorf("saved.JKT = %q, want %q", saved.JKT, "test-jkt-value")
	}
	if saved.TokenType != domain.TokenTypeDPoP {
		t.Errorf("saved.TokenType = %q, want %q", saved.TokenType, domain.TokenTypeDPoP)
	}
}

func TestAuthorizationCodeStrategy_Handle_EmbedsAuthorizationDetailsOnToken(t *testing.T) {
	// ADR-0017: granted-details persisted on the AuthorizationCode at
	// /oauth/authorize must land on the access token at /oauth/token
	// so RAR-aware resource servers (jk-mcp-nwsl, jk-mcp-ecnl) can
	// enforce the per-call permissions the user originally approved.
	f := newAuthCodeFixtures(t)
	// Reseed the code with AuthorizationDetails — the default fixture
	// omits them, so explicitly install them and overwrite the existing
	// seeded code under the same Code value.
	if err := f.codeRepo.Save(context.Background(), &domain.AuthorizationCode{
		Code:                testCode,
		ClientID:            "client-conf",
		Subject:             "user-1",
		RedirectURI:         testRedirect,
		Scopes:              []string{"openid", "email"},
		CodeChallenge:       s256(testVerifier),
		CodeChallengeMethod: "S256",
		AuthorizationDetails: []domain.AuthorizationDetail{
			{Type: domain.AuthorizationDetailTypeMCPTool, Raw: []byte(`{"type":"mcp_tool","tool":"get_standings"}`)},
		},
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("seed Save: %v", err)
	}

	if _, err := f.strategy.Handle(context.Background(), f.req); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	if len(f.tokenRepo.tokens) != 1 {
		t.Fatalf("got %d tokens saved, want 1", len(f.tokenRepo.tokens))
	}
	var saved *domain.Token
	for _, tok := range f.tokenRepo.tokens {
		saved = tok
	}
	if len(saved.AuthorizationDetails) != 1 {
		t.Fatalf("Token.AuthorizationDetails len = %d, want 1", len(saved.AuthorizationDetails))
	}
	if saved.AuthorizationDetails[0].Type != domain.AuthorizationDetailTypeMCPTool {
		t.Errorf("Type = %q, want mcp_tool", saved.AuthorizationDetails[0].Type)
	}
}

// TestAuthorizationCodeStrategy_Handle_StampsAcrValuePassword covers
// ADR-0024 — every authorization_code redemption re-authenticates the
// user from scratch via login-ui's one authentication method, so the
// issued token always carries domain.AcrValuePassword.
func TestAuthorizationCodeStrategy_Handle_StampsAcrValuePassword(t *testing.T) {
	f := newAuthCodeFixtures(t)

	if _, err := f.strategy.Handle(context.Background(), f.req); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	var saved *domain.Token
	for _, tok := range f.tokenRepo.tokens {
		saved = tok
	}
	if saved == nil {
		t.Fatal("expected a token to be saved")
	}
	if saved.Acr != domain.AcrValuePassword {
		t.Errorf("Acr = %q, want %q", saved.Acr, domain.AcrValuePassword)
	}
}

func TestAuthorizationCodeStrategy_Handle_MissingCode_InvalidRequest(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	f.req.Code = ""

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrInvalidRequest) {
		t.Errorf("err = %v, want wrapping ErrInvalidRequest", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_MissingRedirectURI_InvalidRequest(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	f.req.RedirectURI = ""

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrInvalidRequest) {
		t.Errorf("err = %v, want wrapping ErrInvalidRequest", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_MissingCodeVerifier_InvalidRequest(t *testing.T) {
	// Arrange — PKCE is mandatory (ADR-0009).
	f := newAuthCodeFixtures(t)
	f.req.CodeVerifier = ""

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrInvalidRequest) {
		t.Errorf("err = %v, want wrapping ErrInvalidRequest", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_WrongClientSecret_InvalidClient(t *testing.T) {
	// Arrange — confidential client with wrong secret; clientAuth returns
	// an apperrors.ErrCodeUnauthorized which the handler maps to
	// invalid_client. The strategy must propagate that without wrapping
	// it in ErrInvalidGrant.
	f := newAuthCodeFixtures(t)
	f.req.ClientSecret = "wrong-secret"

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if err == nil {
		t.Fatal("expected error for wrong client secret")
	}
	// The exact mapping is the handler's concern; the strategy just needs to
	// NOT swallow the auth failure. Re-check by confirming the error is not
	// ErrInvalidGrant (which would mean we crossed the wrong wire).
	if errors.Is(err, application.ErrInvalidGrant) {
		t.Errorf("err = %v incorrectly classified as invalid_grant", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_ClientLacksGrantType_UnauthorizedClient(t *testing.T) {
	// Arrange — strip the grant type from the seeded client.
	f := newAuthCodeFixtures(t)
	f.clientAuth.clients["client-conf"].GrantTypes = []domain.GrantType{domain.GrantTypeClientCredentials}

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrUnauthorizedClient) {
		t.Errorf("err = %v, want wrapping ErrUnauthorizedClient", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_UnknownCode_InvalidGrant(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	f.req.Code = "no-such-code"

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrInvalidGrant) {
		t.Errorf("err = %v, want wrapping ErrInvalidGrant", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_ReplayedCode_InvalidGrant(t *testing.T) {
	// Arrange — first call consumes; second call must fail invalid_grant.
	f := newAuthCodeFixtures(t)
	if _, err := f.strategy.Handle(context.Background(), f.req); err != nil {
		t.Fatalf("first Handle: %v", err)
	}

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrInvalidGrant) {
		t.Errorf("err = %v, want ErrInvalidGrant on replayed code", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_WrongClientForCode_InvalidGrant(t *testing.T) {
	// Arrange — register a second client that uses the right secret but
	// did not originate the code.
	f := newAuthCodeFixtures(t)
	f.clientAuth.clients["client-other"] = &domain.Client{
		ID:         "client-other",
		Secret:     "other-secret",
		Type:       domain.ClientTypeConfidential,
		GrantTypes: []domain.GrantType{domain.GrantTypeAuthorizationCode},
	}
	f.req.ClientID = "client-other"
	f.req.ClientSecret = "other-secret"

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrInvalidGrant) {
		t.Errorf("err = %v, want ErrInvalidGrant when client_id doesn't match code", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_WrongRedirectURI_InvalidGrant(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	f.clientAuth.clients["client-conf"].RedirectURIs = append(
		f.clientAuth.clients["client-conf"].RedirectURIs,
		"https://rp.example.com/other-cb",
	)
	f.req.RedirectURI = "https://rp.example.com/other-cb"

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrInvalidGrant) {
		t.Errorf("err = %v, want ErrInvalidGrant when redirect_uri mismatches code", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_NonS256Method_InvalidGrant(t *testing.T) {
	// Arrange — defensive check: even if a "plain" code somehow ended up
	// in the store, the strategy must refuse to honour it.
	f := newAuthCodeFixtures(t)
	f.codeRepo.code.CodeChallengeMethod = "plain"

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrInvalidGrant) {
		t.Errorf("err = %v, want ErrInvalidGrant for non-S256 method", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_WrongVerifier_InvalidGrant(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	f.req.CodeVerifier = "attacker-guess-that-doesnt-match-the-challenge"

	// Act
	_, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if !errors.Is(err, application.ErrInvalidGrant) {
		t.Errorf("err = %v, want ErrInvalidGrant for wrong code_verifier", err)
	}
}

func TestAuthorizationCodeStrategy_Handle_PublicClientNoSecretAccepted(t *testing.T) {
	// Arrange — public client (no secret) presents an empty secret. The
	// seeded code is updated to belong to this client; the secret store
	// also has empty Secret so the constant-time compare passes.
	f := newAuthCodeFixtures(t)
	f.clientAuth.clients["client-pub"] = &domain.Client{
		ID:           "client-pub",
		Secret:       "",
		Type:         domain.ClientTypePublic,
		Scopes:       []string{"openid"},
		RedirectURIs: []string{testRedirect},
		GrantTypes:   []domain.GrantType{domain.GrantTypeAuthorizationCode},
	}
	f.codeRepo.code.ClientID = "client-pub"
	f.req.ClientID = "client-pub"
	f.req.ClientSecret = ""

	// Act
	resp, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if err != nil {
		t.Fatalf("public client should be accepted with empty secret, got: %v", err)
	}
	if resp.AccessToken == "" {
		t.Error("public client AccessToken is empty")
	}
}

// --- E7-S3c: active_account_id claim wiring ---

// fakeActiveAccountFetcher is a controllable ports.ActiveAccountFetcher
// stand-in for tests that need to verify the strategy's fetch-and-stamp
// behaviour, plus the non-fatal fallback when the fetch fails.
type fakeActiveAccountFetcher struct {
	resp string
	err  error
	// gotUserID records the last userID passed to GetActiveAccount so
	// tests can assert the strategy called the fetcher with the code's
	// subject (not e.g. the client ID).
	gotUserID string
}

func (f *fakeActiveAccountFetcher) GetActiveAccount(_ context.Context, userID string) (string, error) {
	f.gotUserID = userID
	return f.resp, f.err
}

func TestAuthorizationCodeStrategy_Handle_StampsActiveAccountIDFromFetcher(t *testing.T) {
	f := newAuthCodeFixtures(t)
	af := &fakeActiveAccountFetcher{resp: "acc-abc"}
	f.strategy.WithActiveAccountFetcher(af)

	resp, err := f.strategy.Handle(context.Background(), f.req)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	saved, ok := f.tokenRepo.tokens[resp.AccessToken]
	if !ok {
		t.Fatalf("no token saved under %q", resp.AccessToken)
	}
	if saved.ActiveAccountID != "acc-abc" {
		t.Errorf("saved.ActiveAccountID = %q, want acc-abc", saved.ActiveAccountID)
	}
	if af.gotUserID != "user-1" {
		t.Errorf("fetcher called with userID = %q, want user-1 (code subject)", af.gotUserID)
	}
}

func TestAuthorizationCodeStrategy_Handle_EmptyActiveAccountIDWhenFetcherUnwired(t *testing.T) {
	f := newAuthCodeFixtures(t)
	// Deliberately do NOT wire the fetcher.

	resp, err := f.strategy.Handle(context.Background(), f.req)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	saved := f.tokenRepo.tokens[resp.AccessToken]
	if saved.ActiveAccountID != "" {
		t.Errorf("saved.ActiveAccountID = %q, want empty when fetcher unwired", saved.ActiveAccountID)
	}
}

func TestAuthorizationCodeStrategy_Handle_FetcherErrorIsNonFatal(t *testing.T) {
	f := newAuthCodeFixtures(t)
	af := &fakeActiveAccountFetcher{err: errors.New("identity-service down")}
	f.strategy.WithActiveAccountFetcher(af)

	resp, err := f.strategy.Handle(context.Background(), f.req)
	if err != nil {
		t.Fatalf("Handle should succeed despite fetcher error: %v", err)
	}
	saved := f.tokenRepo.tokens[resp.AccessToken]
	if saved.ActiveAccountID != "" {
		t.Errorf("saved.ActiveAccountID = %q, want empty on fetcher error (non-fatal)", saved.ActiveAccountID)
	}
}

// --- E8-S4: plan_ids claim wiring ---

// fakeUserPlansFetcher is a controllable ports.UserPlansFetcher stand-
// in for tests that need to verify the strategy's fetch-and-stamp
// behaviour, plus the non-fatal fallback when the fetch fails.
type fakeUserPlansFetcher struct {
	resp []string
	err  error
	// gotUserID and gotActiveAccountID record the arguments the
	// strategy passed on the last call so tests can assert the
	// fetcher saw (code.Subject, resolvedActiveAccountID).
	gotUserID          string
	gotActiveAccountID string
}

func (f *fakeUserPlansFetcher) GetUserPlans(_ context.Context, userID, activeAccountID string) ([]string, error) {
	f.gotUserID = userID
	f.gotActiveAccountID = activeAccountID
	return f.resp, f.err
}

// newAuthCodeFixturesWithIDToken returns fixtures wired with a real
// IDTokenGenerator so maybeIssueIDToken runs the plan_ids resolution
// path (which only fires when the strategy was configured for OIDC).
func newAuthCodeFixturesWithIDToken(t *testing.T) *authCodeFixtures {
	t.Helper()
	f := newAuthCodeFixtures(t)
	ks := newTestKeySet(t, "kid-test-plans")
	idGen := application.NewIDTokenGenerator(ks, "https://auth.test")
	// Rebuild the strategy with the generator wired. The fixtures'
	// mocks are reused verbatim — mutating f.strategy keeps the test
	// data flow (f.req, f.tokenRepo) consistent.
	f.strategy = application.NewAuthorizationCodeStrategy(
		f.clientAuth, f.codeRepo, f.tokenRepo, f.refreshTokenRepo,
		&mockTokenGen{}, nil, nil, idGen,
		time.Hour, 7*24*time.Hour, 5*time.Minute, nil,
	)
	return f
}

// TestAuthorizationCodeStrategy_Handle_CallsUserPlansFetcher asserts
// the fetcher receives (code.Subject, resolvedActiveAccountID) on a
// successful code redemption that issues an id_token. The claim
// emission wire-shape is already pinned by go-platform/jwtutil tests;
// this test pins the strategy-to-fetcher integration point.
func TestAuthorizationCodeStrategy_Handle_CallsUserPlansFetcher(t *testing.T) {
	f := newAuthCodeFixturesWithIDToken(t)
	af := &fakeActiveAccountFetcher{resp: "acc-abc"}
	pf := &fakeUserPlansFetcher{resp: []string{"plan-free"}}
	f.strategy.WithActiveAccountFetcher(af).WithUserPlansFetcher(pf)

	if _, err := f.strategy.Handle(context.Background(), f.req); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if pf.gotUserID != "user-1" {
		t.Errorf("fetcher.userID = %q, want user-1 (code subject)", pf.gotUserID)
	}
	if pf.gotActiveAccountID != "acc-abc" {
		t.Errorf("fetcher.activeAccountID = %q, want acc-abc", pf.gotActiveAccountID)
	}
}

// TestAuthorizationCodeStrategy_Handle_UnwiredPlansFetcherIsNonFatal
// pins the degradation contract: an unset AUTH_ENTITLEMENTS_SERVICE_URL
// must not take down token issuance.
func TestAuthorizationCodeStrategy_Handle_UnwiredPlansFetcherIsNonFatal(t *testing.T) {
	f := newAuthCodeFixturesWithIDToken(t)
	// Deliberately do NOT wire the plans fetcher.
	f.strategy.WithActiveAccountFetcher(&fakeActiveAccountFetcher{resp: "acc-abc"})

	if _, err := f.strategy.Handle(context.Background(), f.req); err != nil {
		t.Fatalf("Handle must succeed with unwired plans fetcher: %v", err)
	}
}

// TestAuthorizationCodeStrategy_Handle_PlansFetcherErrorIsNonFatal
// pins the same fallback behaviour the active-account fetcher has: a
// fetch failure must not surface to the user.
func TestAuthorizationCodeStrategy_Handle_PlansFetcherErrorIsNonFatal(t *testing.T) {
	f := newAuthCodeFixturesWithIDToken(t)
	pf := &fakeUserPlansFetcher{err: errors.New("entitlements-service down")}
	f.strategy.
		WithActiveAccountFetcher(&fakeActiveAccountFetcher{resp: "acc-abc"}).
		WithUserPlansFetcher(pf)

	if _, err := f.strategy.Handle(context.Background(), f.req); err != nil {
		t.Fatalf("Handle must succeed despite plans fetcher error: %v", err)
	}
}

// fakeUserEntitlementsFetcher is a controllable
// ports.UserEntitlementsFetcher stand-in. Mirrors fakeUserPlansFetcher
// so the strategy tests document both fetchers side-by-side.
type fakeUserEntitlementsFetcher struct {
	resp map[string]domain.EntitlementClaim
	err  error
	// gotUserID records the arg the strategy passed so tests can
	// assert the fetcher saw code.Subject.
	gotUserID string
}

func (f *fakeUserEntitlementsFetcher) GetUserEntitlements(_ context.Context, userID string) (map[string]domain.EntitlementClaim, error) {
	f.gotUserID = userID
	return f.resp, f.err
}

// TestAuthorizationCodeStrategy_Handle_CallsUserEntitlementsFetcher
// pins the strategy-to-fetcher integration point for the ADR-0028
// Decision 2 entitlements claim.
func TestAuthorizationCodeStrategy_Handle_CallsUserEntitlementsFetcher(t *testing.T) {
	f := newAuthCodeFixturesWithIDToken(t)
	ef := &fakeUserEntitlementsFetcher{resp: map[string]domain.EntitlementClaim{
		"aurora": {Status: "trialing", PlanCode: "aurora-pro"},
	}}
	f.strategy.WithUserEntitlementsFetcher(ef)

	if _, err := f.strategy.Handle(context.Background(), f.req); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if ef.gotUserID != "user-1" {
		t.Errorf("fetcher.userID = %q, want user-1 (code subject)", ef.gotUserID)
	}
}

// TestAuthorizationCodeStrategy_Handle_UnwiredEntitlementsFetcherIsNonFatal
// pins the degradation contract for the entitlements path.
func TestAuthorizationCodeStrategy_Handle_UnwiredEntitlementsFetcherIsNonFatal(t *testing.T) {
	f := newAuthCodeFixturesWithIDToken(t)
	// Deliberately do NOT wire the entitlements fetcher.

	if _, err := f.strategy.Handle(context.Background(), f.req); err != nil {
		t.Fatalf("Handle must succeed with unwired entitlements fetcher: %v", err)
	}
}

// TestAuthorizationCodeStrategy_Handle_EntitlementsFetcherErrorIsNonFatal
// pins the non-fatal fallback contract.
func TestAuthorizationCodeStrategy_Handle_EntitlementsFetcherErrorIsNonFatal(t *testing.T) {
	f := newAuthCodeFixturesWithIDToken(t)
	ef := &fakeUserEntitlementsFetcher{err: errors.New("entitlements-service down")}
	f.strategy.WithUserEntitlementsFetcher(ef)

	if _, err := f.strategy.Handle(context.Background(), f.req); err != nil {
		t.Fatalf("Handle must succeed despite entitlements fetcher error: %v", err)
	}
}

// --- ADR-0030 / RFC 8707: redemption narrows within the code's resources ---

// reseedCodeWithResources replaces the fixture's seeded code with one bound
// to the given RFC 8707 resources, mirroring what /oauth/authorize persists.
func reseedCodeWithResources(t *testing.T, f *authCodeFixtures, resources []string) {
	t.Helper()
	if err := f.codeRepo.Save(context.Background(), &domain.AuthorizationCode{
		Code:                testCode,
		ClientID:            "client-conf",
		Subject:             "user-1",
		RedirectURI:         testRedirect,
		Scopes:              []string{"openid", "email"},
		Resources:           resources,
		CodeChallenge:       s256(testVerifier),
		CodeChallengeMethod: "S256",
		IssuedAt:            time.Now(),
		ExpiresAt:           time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("reseed Save: %v", err)
	}
}

func TestAuthCodeStrategy_InheritsCodeResources(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	reseedCodeWithResources(t, f, []string{"https://a.example.com"})
	f.strategy.WithResourceResolver(
		application.NewResourceResolver([]string{"https://a.example.com"}, nil))

	// Act
	resp, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	saved := f.tokenRepo.tokens[resp.AccessToken]
	if saved == nil {
		t.Fatal("token was not persisted")
	}
	if len(saved.Audience) != 1 || saved.Audience[0] != "https://a.example.com" {
		t.Errorf("saved.Audience = %q, want [https://a.example.com]", saved.Audience)
	}
}

func TestAuthCodeStrategy_NarrowsToASubsetOfTheCode(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	reseedCodeWithResources(t, f, []string{"https://a.example.com", "https://b.example.com"})
	f.strategy.WithResourceResolver(
		application.NewResourceResolver([]string{"https://a.example.com", "https://b.example.com"}, nil))
	req := f.req
	req.Resources = []string{"https://b.example.com"}

	// Act
	resp, err := f.strategy.Handle(context.Background(), req)

	// Assert
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	saved := f.tokenRepo.tokens[resp.AccessToken]
	if len(saved.Audience) != 1 || saved.Audience[0] != "https://b.example.com" {
		t.Errorf("saved.Audience = %q, want [https://b.example.com]", saved.Audience)
	}
}

// The target is deployment-allowed but was never bound to this code, so
// redeeming it must fail rather than widening the code's audience.
func TestAuthCodeStrategy_CannotWidenBeyondTheCode(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	reseedCodeWithResources(t, f, []string{"https://a.example.com"})
	f.strategy.WithResourceResolver(
		application.NewResourceResolver([]string{"https://a.example.com", "https://b.example.com"}, nil))
	req := f.req
	req.Resources = []string{"https://b.example.com"}

	// Act
	_, err := f.strategy.Handle(context.Background(), req)

	// Assert
	if !errors.Is(err, domain.ErrInvalidTarget) {
		t.Fatalf("err = %v, want it to wrap domain.ErrInvalidTarget", err)
	}
}

// Without this the restriction would decay on the first refresh.
func TestAuthCodeStrategy_RefreshTokenCarriesCodeResources(t *testing.T) {
	// Arrange
	f := newAuthCodeFixtures(t)
	reseedCodeWithResources(t, f, []string{"https://a.example.com"})
	f.strategy.WithResourceResolver(
		application.NewResourceResolver([]string{"https://a.example.com"}, nil))

	// Act
	resp, err := f.strategy.Handle(context.Background(), f.req)

	// Assert
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if resp.RefreshToken == "" {
		t.Fatal("no refresh token issued")
	}
	rt, err := f.refreshTokenRepo.FindByRaw(context.Background(), resp.RefreshToken)
	if err != nil {
		t.Fatalf("refresh token not found: %v", err)
	}
	if len(rt.Resources) != 1 || rt.Resources[0] != "https://a.example.com" {
		t.Errorf("rt.Resources = %q, want [https://a.example.com]", rt.Resources)
	}
}
