package clientfetch_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/adapters/outbound/clientfetch"
)

// newLoopbackFetcher builds a fetcher that permits loopback, which every test
// using httptest needs: httptest listens on 127.0.0.1, the exact address the
// guard exists to refuse.
func newLoopbackFetcher(t *testing.T, maxBytes int64) *clientfetch.Fetcher {
	t.Helper()
	return clientfetch.New(clientfetch.Config{AllowLoopback: true, MaxBytes: maxBytes})
}

func TestFetcher_Get_ReturnsBody(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(srv.Close)
	f := newLoopbackFetcher(t, 0)

	// Act
	body, err := f.Get(context.Background(), srv.URL)

	// Assert
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(body) != `{"keys":[]}` {
		t.Errorf("body = %q, want the served document", body)
	}
}

func TestFetcher_Get_SendsAcceptJSON(t *testing.T) {
	// Arrange — RFC 9449-adjacent hygiene: the draft (§6) asks for an explicit
	// Accept, and §10.7.1 wants the request to carry nothing else identifying.
	var gotAccept, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		gotCookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	f := newLoopbackFetcher(t, 0)

	// Act
	if _, err := f.Get(context.Background(), srv.URL); err != nil {
		t.Fatalf("Get: %v", err)
	}

	// Assert
	if gotAccept != "application/json" {
		t.Errorf("Accept = %q, want application/json", gotAccept)
	}
	if gotCookie != "" {
		t.Errorf("Cookie = %q, want no cookie header", gotCookie)
	}
}

func TestFetcher_Get_RejectsNonHTTPSScheme(t *testing.T) {
	// Arrange — a plain-http URL on a non-loopback host must never be fetched,
	// even when loopback is permitted for development.
	f := newLoopbackFetcher(t, 0)

	tests := []struct {
		name, url string
	}{
		{name: "http on a public host", url: "http://keys.example.com/jwks.json"},
		{name: "file scheme", url: "file:///etc/passwd"},
		{name: "gopher scheme", url: "gopher://example.com/"},
		{name: "scheme-less reference", url: "keys.example.com/jwks.json"},
		{name: "empty", url: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Act
			_, err := f.Get(context.Background(), tc.url)

			// Assert
			if !errors.Is(err, clientfetch.ErrInvalidURL) {
				t.Fatalf("Get(%q) error = %v, want ErrInvalidURL", tc.url, err)
			}
		})
	}
}

func TestFetcher_Get_RejectsURLsThatCarryMoreThanALocation(t *testing.T) {
	// Arrange — userinfo smuggles credentials at the upstream and is a known
	// parser-confusion vector; a fragment is never sent on the wire and its
	// presence means the caller stored something it did not intend to fetch.
	f := newLoopbackFetcher(t, 0)

	tests := []struct {
		name, url string
	}{
		{name: "userinfo", url: "https://user:pass@keys.example.com/jwks.json"},
		{name: "username only", url: "https://user@keys.example.com/jwks.json"},
		{name: "fragment", url: "https://keys.example.com/jwks.json#frag"},
		{name: "no host", url: "https:///jwks.json"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Act
			_, err := f.Get(context.Background(), tc.url)

			// Assert
			if !errors.Is(err, clientfetch.ErrInvalidURL) {
				t.Fatalf("Get(%q) error = %v, want ErrInvalidURL", tc.url, err)
			}
		})
	}
}

func TestFetcher_Get_RefusesLoopbackWhenNotPermitted(t *testing.T) {
	// Arrange — the production shape. The URL is syntactically fine and the
	// scheme check passes; only the resolved address disqualifies it.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	f := clientfetch.New(clientfetch.Config{AllowLoopback: false})
	httpsURL := "https" + strings.TrimPrefix(srv.URL, "http")

	// Act
	_, err := f.Get(context.Background(), httpsURL)

	// Assert
	if !errors.Is(err, clientfetch.ErrBlockedAddress) {
		t.Fatalf("Get(%q) error = %v, want ErrBlockedAddress", httpsURL, err)
	}
}

func TestFetcher_Get_RefusesAddressesByResolvedIPNotByHostname(t *testing.T) {
	// Arrange — the guard must run on the address net/http actually dials, not
	// on the hostname. "localhost" is a name, not a literal: a parse-time
	// hostname check would also need its own resolution, and the two lookups
	// can disagree (DNS rebinding). Dialing is the only moment the answer is
	// authoritative.
	f := clientfetch.New(clientfetch.Config{AllowLoopback: false})

	tests := []struct {
		name, url string
	}{
		{name: "loopback by name", url: "https://localhost:1/jwks.json"},
		{name: "loopback literal", url: "https://127.0.0.1:1/jwks.json"},
		{name: "loopback literal v6", url: "https://[::1]:1/jwks.json"},
		{name: "ipv4-mapped loopback", url: "https://[::ffff:127.0.0.1]:1/jwks.json"},
		{name: "cloud metadata service", url: "https://169.254.169.254/latest/meta-data/"},
		{name: "private class A", url: "https://10.0.0.1/jwks.json"},
		{name: "private class B", url: "https://172.16.0.1/jwks.json"},
		{name: "private class C", url: "https://192.168.1.1/jwks.json"},
		{name: "unique local v6", url: "https://[fd00::1]/jwks.json"},
		{name: "link local v6", url: "https://[fe80::1]/jwks.json"},
		{name: "unspecified", url: "https://0.0.0.0/jwks.json"},
		{name: "carrier-grade NAT", url: "https://100.64.0.1/jwks.json"},
		{name: "multicast", url: "https://224.0.0.1/jwks.json"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Act
			_, err := f.Get(context.Background(), tc.url)

			// Assert
			if !errors.Is(err, clientfetch.ErrBlockedAddress) {
				t.Fatalf("Get(%q) error = %v, want ErrBlockedAddress", tc.url, err)
			}
		})
	}
}

func TestFetcher_Get_DoesNotFollowRedirects(t *testing.T) {
	// Arrange — an allow-list applied to the first hop is worthless if the
	// second hop is followed. The guard runs per-connection so a redirect is
	// also address-checked, but the draft (§6) says MUST NOT follow at all.
	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(upstream.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, upstream.URL, http.StatusFound)
	}))
	t.Cleanup(redirector.Close)
	f := newLoopbackFetcher(t, 0)

	// Act
	_, err := f.Get(context.Background(), redirector.URL)

	// Assert
	if !errors.Is(err, clientfetch.ErrUnexpectedStatus) {
		t.Fatalf("Get error = %v, want ErrUnexpectedStatus (a redirect is a failed fetch)", err)
	}
	if got := upstreamHits.Load(); got != 0 {
		t.Errorf("redirect target was fetched %d times, want 0", got)
	}
}

func TestFetcher_Get_RejectsNon200(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(srv.Close)
	f := newLoopbackFetcher(t, 0)

	// Act
	_, err := f.Get(context.Background(), srv.URL)

	// Assert
	if !errors.Is(err, clientfetch.ErrUnexpectedStatus) {
		t.Fatalf("Get error = %v, want ErrUnexpectedStatus", err)
	}
}

func TestFetcher_Get_RejectsOversizeBodyRatherThanTruncating(t *testing.T) {
	// Arrange — a truncated body that still parses is the dangerous outcome:
	// the caller would act on a partial document. Exceeding the cap must be an
	// error, so the body is read to one byte past the limit and refused.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[` + strings.Repeat("0", 4096) + `]}`))
	}))
	t.Cleanup(srv.Close)
	f := newLoopbackFetcher(t, 128)

	// Act
	body, err := f.Get(context.Background(), srv.URL)

	// Assert
	if !errors.Is(err, clientfetch.ErrResponseTooLarge) {
		t.Fatalf("Get error = %v, want ErrResponseTooLarge", err)
	}
	if body != nil {
		t.Errorf("body = %q, want nil on an oversize response", body)
	}
}

func TestFetcher_Get_AcceptsBodyExactlyAtTheCap(t *testing.T) {
	// Arrange — the boundary itself: a document of exactly MaxBytes is legal.
	const size = 64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", size)))
	}))
	t.Cleanup(srv.Close)
	f := newLoopbackFetcher(t, size)

	// Act
	body, err := f.Get(context.Background(), srv.URL)

	// Assert
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(body) != size {
		t.Errorf("len(body) = %d, want %d", len(body), size)
	}
}

func TestFetcher_Get_HonorsContextCancellation(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	f := newLoopbackFetcher(t, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Act
	_, err := f.Get(ctx, srv.URL)

	// Assert
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Get error = %v, want context.Canceled", err)
	}
}

func TestCheckAddr(t *testing.T) {
	// Arrange — the egress table itself. The Get tests above prove the
	// refusals reach the wire-level guard; this one pins the policy, and in
	// particular that a public address is *allowed*. Without that case a
	// guard that refused everything would pass every other test here.
	tests := []struct {
		name          string
		addr          string
		allowLoopback bool
		wantBlocked   bool
	}{
		{name: "public v4", addr: "93.184.216.34"},
		{name: "public v6", addr: "2606:2800:220:1:248:1893:25c8:1946"},
		{name: "public v4 with loopback permitted", addr: "8.8.8.8", allowLoopback: true},
		{name: "loopback refused by default", addr: "127.0.0.1", wantBlocked: true},
		{name: "loopback permitted in development", addr: "127.0.0.1", allowLoopback: true},
		{name: "loopback v6 refused", addr: "::1", wantBlocked: true},
		{name: "ipv4-mapped loopback refused", addr: "::ffff:127.0.0.1", wantBlocked: true},
		{name: "ipv4-mapped loopback permitted in development", addr: "::ffff:127.0.0.1", allowLoopback: true},
		{name: "ipv4-mapped private refused even in development", addr: "::ffff:10.0.0.1", allowLoopback: true, wantBlocked: true},
		// netip's own predicates (IsLoopback, IsPrivate) already see
		// through a 4-in-6 address, but Prefix.Contains does not: a v4
		// prefix never matches a v4-mapped v6 address. Every range that
		// is only covered by the prefix table therefore needs the
		// explicit unmap, and this is the case that proves it.
		{name: "ipv4-mapped carrier-grade NAT", addr: "::ffff:100.64.0.1", wantBlocked: true},
		{name: "ipv4-mapped reserved class E", addr: "::ffff:240.0.0.1", wantBlocked: true},
		{name: "link-local metadata service", addr: "169.254.169.254", wantBlocked: true},
		{name: "private class A", addr: "10.0.0.1", wantBlocked: true},
		{name: "private class B", addr: "172.31.255.255", wantBlocked: true},
		{name: "private class C", addr: "192.168.0.1", wantBlocked: true},
		{name: "unique local v6", addr: "fc00::1", wantBlocked: true},
		{name: "link local v6", addr: "fe80::1", wantBlocked: true},
		{name: "unspecified v4", addr: "0.0.0.0", wantBlocked: true},
		{name: "unspecified v6", addr: "::", wantBlocked: true},
		{name: "multicast", addr: "239.255.255.250", wantBlocked: true},
		{name: "interface-local multicast v6", addr: "ff01::1", wantBlocked: true},
		{name: "carrier-grade NAT", addr: "100.64.0.1", wantBlocked: true},
		{name: "ietf protocol assignments", addr: "192.0.0.1", wantBlocked: true},
		{name: "documentation TEST-NET-1", addr: "192.0.2.1", wantBlocked: true},
		{name: "benchmarking", addr: "198.19.0.1", wantBlocked: true},
		{name: "documentation TEST-NET-2", addr: "198.51.100.1", wantBlocked: true},
		{name: "documentation TEST-NET-3", addr: "203.0.113.1", wantBlocked: true},
		{name: "reserved class E", addr: "240.0.0.1", wantBlocked: true},
		{name: "documentation v6", addr: "2001:db8::1", wantBlocked: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := netip.ParseAddr(tc.addr)
			if err != nil {
				t.Fatalf("netip.ParseAddr(%q): %v", tc.addr, err)
			}

			// Act
			err = clientfetch.CheckAddr(addr, tc.allowLoopback)

			// Assert
			if got := errors.Is(err, clientfetch.ErrBlockedAddress); got != tc.wantBlocked {
				t.Fatalf("CheckAddr(%s, allowLoopback=%t) blocked = %t (err %v), want blocked = %t",
					tc.addr, tc.allowLoopback, got, err, tc.wantBlocked)
			}
		})
	}
}

func TestCheckAddr_RefusesTheZeroAddr(t *testing.T) {
	// Arrange — a netip.Addr that was never set. Fails closed rather than
	// treating "no address" as routable.
	var zero netip.Addr

	// Act
	err := clientfetch.CheckAddr(zero, true)

	// Assert
	if !errors.Is(err, clientfetch.ErrBlockedAddress) {
		t.Fatalf("CheckAddr(zero) error = %v, want ErrBlockedAddress", err)
	}
}
