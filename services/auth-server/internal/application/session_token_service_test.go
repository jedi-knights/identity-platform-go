package application_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/application"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/ports"
)

// fakeUserAuthenticator stubs the identity-service credential call. A
// non-empty wantErr is returned verbatim; otherwise VerifyCredentials
// returns userID.
type fakeUserAuthenticator struct {
	userID  string
	wantErr error
	calls   int
}

func (f *fakeUserAuthenticator) VerifyCredentials(_ context.Context, _, _ string) (string, error) {
	f.calls++
	if f.wantErr != nil {
		return "", f.wantErr
	}
	return f.userID, nil
}

// fakeUserClaimsFetcher stubs the identity-service profile projection.
type fakeUserClaimsFetcher struct {
	claims  *ports.UserClaims
	wantErr error
	calls   int
}

func (f *fakeUserClaimsFetcher) GetUserClaims(_ context.Context, _ string) (*ports.UserClaims, error) {
	f.calls++
	if f.wantErr != nil {
		return nil, f.wantErr
	}
	return f.claims, nil
}

// stubSessionTokenGen records the domain.Token it is asked to sign and
// returns a fixed string so tests can assert on the inputs.
type stubSessionTokenGen struct {
	got    *domain.Token
	signed string
}

func (f *stubSessionTokenGen) Generate(_ context.Context, token *domain.Token) (string, error) {
	f.got = token
	if f.signed == "" {
		return "signed-jwt", nil
	}
	return f.signed, nil
}

func TestSessionTokenService_Mint_HappyPath(t *testing.T) {
	// Arrange
	userAuth := &fakeUserAuthenticator{userID: "user-abc"}
	claims := &fakeUserClaimsFetcher{claims: &ports.UserClaims{
		Subject:       "user-abc",
		Email:         "alice@example.com",
		EmailVerified: true,
		Name:          "Alice Example",
	}}
	gen := &stubSessionTokenGen{}
	svc := application.NewSessionTokenService(userAuth, claims, gen, "test-issuer", time.Hour)

	// Act
	resp, err := svc.Mint(context.Background(), application.MintSessionTokenRequest{
		Email:    "alice@example.com",
		Password: "hunter2hunter2",
		Audience: "cutline",
	})

	// Assert — response + ports + token shape via helpers to keep gocyclo happy.
	if err != nil {
		t.Fatalf("Mint returned error: %v", err)
	}
	assertSessionResponse(t, resp)
	assertCallCounts(t, userAuth, claims)
	assertMintedToken(t, gen.got)
}

func TestSessionTokenService_Mint_RejectsInvalidAudience(t *testing.T) {
	// Arrange
	svc := application.NewSessionTokenService(
		&fakeUserAuthenticator{},
		&fakeUserClaimsFetcher{},
		&stubSessionTokenGen{},
		"test-issuer", time.Hour,
	)

	// Act — each value must fail audience validation.
	badAudiences := []string{"", " ", "1cutline", "cutline!", "CUTLINE", "has.dot",
		"way-too-long-audience-identifier-exceeding-limit-boundary"}
	for _, aud := range badAudiences {
		_, err := svc.Mint(context.Background(), application.MintSessionTokenRequest{
			Email: "a@b.c", Password: "p", Audience: aud,
		})

		// Assert
		if !errors.Is(err, application.ErrInvalidAudience) {
			t.Errorf("audience=%q: got err=%v, want ErrInvalidAudience", aud, err)
		}
	}
}

func TestSessionTokenService_Mint_RejectsInvalidCredentials(t *testing.T) {
	// Arrange — upstream returns Unauthorized
	userAuth := &fakeUserAuthenticator{wantErr: apperrors.New(apperrors.ErrCodeUnauthorized, "bad creds")}
	svc := application.NewSessionTokenService(
		userAuth,
		&fakeUserClaimsFetcher{},
		&stubSessionTokenGen{},
		"test-issuer", time.Hour,
	)

	// Act
	_, err := svc.Mint(context.Background(), application.MintSessionTokenRequest{
		Email: "a@b.c", Password: "wrong", Audience: "cutline",
	})

	// Assert
	if !errors.Is(err, application.ErrInvalidCredentials) {
		t.Errorf("got err=%v, want ErrInvalidCredentials", err)
	}
}

func TestSessionTokenService_Mint_IdentityServiceUnreachable(t *testing.T) {
	// Arrange — upstream returns internal error (infrastructure failure)
	userAuth := &fakeUserAuthenticator{wantErr: apperrors.New(apperrors.ErrCodeInternal, "boom")}
	svc := application.NewSessionTokenService(
		userAuth,
		&fakeUserClaimsFetcher{},
		&stubSessionTokenGen{},
		"test-issuer", time.Hour,
	)

	// Act
	_, err := svc.Mint(context.Background(), application.MintSessionTokenRequest{
		Email: "a@b.c", Password: "p", Audience: "cutline",
	})

	// Assert
	if !errors.Is(err, application.ErrIdentityUnavailable) {
		t.Errorf("got err=%v, want ErrIdentityUnavailable", err)
	}
}

func TestSessionTokenService_Mint_ClaimsFetcherFailure(t *testing.T) {
	// Arrange — credential check succeeds but profile lookup fails.
	userAuth := &fakeUserAuthenticator{userID: "user-abc"}
	claims := &fakeUserClaimsFetcher{wantErr: apperrors.New(apperrors.ErrCodeInternal, "boom")}
	svc := application.NewSessionTokenService(userAuth, claims, &stubSessionTokenGen{}, "test-issuer", time.Hour)

	// Act
	_, err := svc.Mint(context.Background(), application.MintSessionTokenRequest{
		Email: "a@b.c", Password: "p", Audience: "cutline",
	})

	// Assert
	if !errors.Is(err, application.ErrIdentityUnavailable) {
		t.Errorf("got err=%v, want ErrIdentityUnavailable", err)
	}
}

// Helper assertions keep the happy-path test under the gocyclo cap of 7.

func assertSessionResponse(t *testing.T, resp *application.MintSessionTokenResponse) {
	t.Helper()
	if resp.AccessToken != "signed-jwt" {
		t.Errorf("AccessToken = %q, want %q", resp.AccessToken, "signed-jwt")
	}
	if resp.ExpiresIn != 3600 {
		t.Errorf("ExpiresIn = %d, want 3600", resp.ExpiresIn)
	}
}

func assertCallCounts(t *testing.T, userAuth *fakeUserAuthenticator, claims *fakeUserClaimsFetcher) {
	t.Helper()
	if userAuth.calls != 1 {
		t.Errorf("UserAuthenticator calls = %d, want 1", userAuth.calls)
	}
	if claims.calls != 1 {
		t.Errorf("UserClaimsFetcher calls = %d, want 1", claims.calls)
	}
}

func assertMintedToken(t *testing.T, tok *domain.Token) {
	t.Helper()
	if tok == nil {
		t.Fatal("TokenGenerator was not called")
	}
	if tok.Subject != "user-abc" {
		t.Errorf("token.Subject = %q, want user-abc", tok.Subject)
	}
	if got := tok.Audience; len(got) != 1 || got[0] != "cutline" {
		t.Errorf("token.Audience = %v, want [cutline]", got)
	}
	if string(tok.ActorType) != "user" {
		t.Errorf("token.ActorType = %q, want user", tok.ActorType)
	}
	if tok.ExpiresAt.Before(tok.IssuedAt) {
		t.Errorf("ExpiresAt (%v) is before IssuedAt (%v)", tok.ExpiresAt, tok.IssuedAt)
	}
}
