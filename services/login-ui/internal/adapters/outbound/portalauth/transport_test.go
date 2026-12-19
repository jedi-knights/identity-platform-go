package portalauth_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/portalauth"
)

// staticSource returns the same token on every call. The export is
// through the unexported tokenProvider interface — Transport's Source
// field accepts anything implementing Token(ctx).
type staticSource struct{ tok string }

func (s staticSource) Token(context.Context) (string, error) { return s.tok, nil }

// errSource returns an error on every Token call. Transport should
// surface it unchanged to the caller (wrapped).
type errSource struct{ err error }

func (s errSource) Token(context.Context) (string, error) { return "", s.err }

func TestTransport_AttachesBearerHeader(t *testing.T) {
	var gotHeader string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	client := &http.Client{Transport: &portalauth.Transport{Source: staticSource{tok: "abc"}}}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, backend.URL, strings.NewReader(""))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = resp.Body.Close()
	if gotHeader != "Bearer abc" {
		t.Errorf("Authorization = %q, want %q", gotHeader, "Bearer abc")
	}
}

func TestTransport_CallerRequestUnchanged(t *testing.T) {
	// Transport must not mutate the caller's *http.Request — spec says
	// the request is "inspected and copied, but not modified."
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	client := &http.Client{Transport: &portalauth.Transport{Source: staticSource{tok: "abc"}}}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, backend.URL, nil)
	if _, err := client.Do(req); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "" {
		t.Errorf("caller request mutated: Authorization = %q, want empty", got)
	}
}

func TestTransport_SurfacesTokenError(t *testing.T) {
	boom := errors.New("token mint failed")
	client := &http.Client{Transport: &portalauth.Transport{Source: errSource{err: boom}}}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://unused", nil)
	_, err := client.Do(req)
	if err == nil || !strings.Contains(err.Error(), "token mint failed") {
		t.Fatalf("Do: err = %v, want wrapped 'token mint failed'", err)
	}
}
