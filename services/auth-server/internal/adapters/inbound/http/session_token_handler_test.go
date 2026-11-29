package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jedi-knights/go-logging/pkg/logging"

	inboundhttp "github.com/ocrosby/identity-platform-go/services/auth-server/internal/adapters/inbound/http"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/application"
)

// stubMinter records the last request and returns a canned response or error.
type stubMinter struct {
	got     application.MintSessionTokenRequest
	resp    *application.MintSessionTokenResponse
	wantErr error
	calls   int
}

func (s *stubMinter) Mint(_ context.Context, req application.MintSessionTokenRequest) (*application.MintSessionTokenResponse, error) {
	s.calls++
	s.got = req
	if s.wantErr != nil {
		return nil, s.wantErr
	}
	return s.resp, nil
}

func newNoopLogger() logging.Logger {
	return logging.New(logging.Config{Output: io.Discard})
}

func TestSessionTokenHandler_Mint_HappyPath(t *testing.T) {
	// Arrange
	minter := &stubMinter{resp: &application.MintSessionTokenResponse{
		AccessToken: "signed-jwt",
		ExpiresIn:   86400,
	}}
	h := inboundhttp.NewSessionTokenHandler(minter, newNoopLogger())
	req := httptest.NewRequest(http.MethodPost, "/internal/mint-session-token",
		strings.NewReader(`{"email":"a@b.c","password":"p","audience":"cutline"}`))
	rec := httptest.NewRecorder()

	// Act
	h.Mint(rec, req)

	// Assert
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: body=%s", rec.Code, rec.Body.String())
	}
	assertHappyPathBody(t, rec.Body.Bytes())
	assertMinterInvocation(t, minter)
}

func assertHappyPathBody(t *testing.T, raw []byte) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if got := body["access_token"]; got != "signed-jwt" {
		t.Errorf("access_token = %v, want signed-jwt", got)
	}
	if got := body["token_type"]; got != "Bearer" {
		t.Errorf("token_type = %v, want Bearer", got)
	}
	if got := body["expires_in"]; got != float64(86400) {
		t.Errorf("expires_in = %v, want 86400", got)
	}
}

func assertMinterInvocation(t *testing.T, minter *stubMinter) {
	t.Helper()
	if minter.calls != 1 {
		t.Errorf("minter calls = %d, want 1", minter.calls)
	}
	if minter.got.Audience != "cutline" {
		t.Errorf("audience forwarded = %q, want cutline", minter.got.Audience)
	}
}

func TestSessionTokenHandler_Mint_RejectsMalformedBody(t *testing.T) {
	// Arrange
	h := inboundhttp.NewSessionTokenHandler(&stubMinter{}, newNoopLogger())
	req := httptest.NewRequest(http.MethodPost, "/internal/mint-session-token",
		bytes.NewReader([]byte(`not json`)))
	rec := httptest.NewRecorder()

	// Act
	h.Mint(rec, req)

	// Assert
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestSessionTokenHandler_Mint_MapsSentinelErrors(t *testing.T) {
	// Arrange — table of sentinel → expected HTTP status.
	cases := []struct {
		name       string
		err        error
		wantStatus int
	}{
		{"invalid audience", application.ErrInvalidAudience, http.StatusBadRequest},
		{"invalid credentials", application.ErrInvalidCredentials, http.StatusUnauthorized},
		{"identity unavailable", application.ErrIdentityUnavailable, http.StatusBadGateway},
		{"unexpected error", errors.New("boom"), http.StatusInternalServerError},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Arrange
			h := inboundhttp.NewSessionTokenHandler(&stubMinter{wantErr: c.err}, newNoopLogger())
			req := httptest.NewRequest(http.MethodPost, "/internal/mint-session-token",
				strings.NewReader(`{"email":"a@b.c","password":"p","audience":"cutline"}`))
			rec := httptest.NewRecorder()

			// Act
			h.Mint(rec, req)

			// Assert
			if rec.Code != c.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, c.wantStatus)
			}
		})
	}
}
