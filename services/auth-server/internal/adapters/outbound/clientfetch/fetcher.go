// Package clientfetch performs guarded HTTP GETs against URLs that a client
// chose rather than this deployment.
//
// Every other outbound adapter in this service talks to a sibling service at
// an address an operator configured. This one talks to whatever a client put
// in its registration — today the RFC 7523 `jwks_uri` of ADR-0023, and the
// Client ID Metadata Document of ADR-0032 once that lands. That inverts the
// trust relationship, so the fetch needs controls the shared outbound client
// deliberately does not have:
//
//   - https only, or http to a loopback host when AllowLoopback is set for
//     local development.
//   - the resolved address is screened at dial time against RFC 6890
//     special-use ranges, so the platform cannot be used to reach link-local
//     metadata services, private ranges, or anything on the loopback.
//   - redirects are never followed.
//   - the response body is size-capped, and exceeding the cap is an error
//     rather than a truncated parse.
//
// The shared *http.Client must not be given these controls: it reaches
// client-registry-service, identity-service and entitlements-service at
// cluster-internal addresses that are private by design.
package clientfetch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// Sentinel errors. Callers distinguish a refusal this package made (the URL
// or its address is not one we will fetch) from an upstream failure, because
// the first is terminal for that client and the second may be transient.
var (
	// ErrInvalidURL means the URL was refused before any network call.
	ErrInvalidURL = errors.New("clientfetch: url is not fetchable")

	// ErrBlockedAddress means the URL resolved to an address this platform
	// refuses to connect to.
	ErrBlockedAddress = errors.New("clientfetch: address is not routable for client-supplied URLs")

	// ErrUnexpectedStatus means the upstream answered with something other
	// than 200 — a redirect included, since redirects are not followed.
	ErrUnexpectedStatus = errors.New("clientfetch: upstream status is not 200")

	// ErrResponseTooLarge means the body exceeded MaxBytes.
	ErrResponseTooLarge = errors.New("clientfetch: response exceeds the size cap")
)

const (
	// defaultTimeout matches the shared outbound client's timeout. A
	// client-chosen host must never be able to hold a request open longer
	// than a sibling service can.
	defaultTimeout = 5 * time.Second

	// defaultMaxBytes caps the response body at 64 KiB. A JWKS with a
	// dozen RS256 keys is roughly 5 KiB; a Client ID Metadata Document is
	// capped far lower by its own call site (draft §10.11 recommends 5 KB).
	// This is the backstop for anything that forgets to choose.
	defaultMaxBytes int64 = 64 << 10

	// dialTimeout bounds the connect phase on its own so a host that
	// accepts packets but never completes the handshake cannot consume the
	// whole request budget.
	dialTimeout = 3 * time.Second
)

// Config configures a Fetcher. The zero value is the production shape:
// loopback refused, default timeout, default size cap.
type Config struct {
	// AllowLoopback permits http and loopback addresses, for running a
	// client's JWKS endpoint on the same machine during development. Must
	// stay false in production: it is the one setting that re-opens
	// 127.0.0.1 to a client-supplied URL.
	AllowLoopback bool

	// Timeout bounds the whole request. Zero selects defaultTimeout.
	Timeout time.Duration

	// MaxBytes caps the response body. Zero selects defaultMaxBytes.
	MaxBytes int64
}

// Fetcher performs guarded GETs. Safe for concurrent use.
type Fetcher struct {
	client        *http.Client
	maxBytes      int64
	allowLoopback bool
}

// New builds a Fetcher from cfg.
func New(cfg Config) *Fetcher {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	return &Fetcher{
		client: &http.Client{
			Timeout:       timeout,
			Transport:     otelhttp.NewTransport(transport(cfg.AllowLoopback)),
			CheckRedirect: noRedirects,
		},
		maxBytes:      maxBytes,
		allowLoopback: cfg.AllowLoopback,
	}
}

// Get fetches rawURL and returns the response body.
//
// Returns ErrInvalidURL when the URL is refused before any network call,
// ErrBlockedAddress when it resolves to an address we will not connect to,
// ErrUnexpectedStatus for any status other than 200, and ErrResponseTooLarge
// when the body exceeds the configured cap.
func (f *Fetcher) Get(ctx context.Context, rawURL string) ([]byte, error) {
	if err := validateURL(rawURL, f.allowLoopback); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	// Accept is the only header sent. The request must carry nothing that
	// identifies a user to a host the client controls (ADR-0032, draft §11.1).
	req.Header.Set("Accept", "application/json")

	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("clientfetch: get %s: %w", rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %d", ErrUnexpectedStatus, resp.StatusCode)
	}
	return f.readBody(resp.Body)
}

// readBody reads at most MaxBytes, treating anything longer as an error.
//
// Reading MaxBytes+1 is what distinguishes "exactly at the cap" from "over
// it": a LimitReader of MaxBytes alone would hand back a silently truncated
// document that may still parse.
func (f *Fetcher) readBody(body io.Reader) ([]byte, error) {
	buf, err := io.ReadAll(io.LimitReader(body, f.maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("clientfetch: read body: %w", err)
	}
	if int64(len(buf)) > f.maxBytes {
		return nil, fmt.Errorf("%w: over %d bytes", ErrResponseTooLarge, f.maxBytes)
	}
	return buf, nil
}

// noRedirects refuses to follow any redirect, per ADR-0032's egress rules
// (draft §6 MUST NOT). Returning ErrUseLastResponse hands the 3xx back as a
// normal response, which Get then rejects on status — an allow-list applied
// only to the first hop would otherwise be bypassed by the second.
func noRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// transport builds the RoundTripper for client-supplied fetches.
//
// Proxy is deliberately nil. ProxyFromEnvironment would send every request to
// the proxy's address instead of the target's, so the dial-time address guard
// below would screen the proxy and the proxy would happily fetch the blocked
// target on our behalf.
//
// Keep-alives are disabled: idle connections to arbitrary client-chosen hosts
// are a pool the client controls, and with a per-URI response cache upstream
// there is nothing to reuse them for.
func transport(allowLoopback bool) http.RoundTripper {
	return &http.Transport{
		Proxy:               nil,
		DialContext:         guardedDialer(allowLoopback).DialContext,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: dialTimeout,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// guardedDialer returns a dialer that screens the resolved address.
//
// The check lives in Control, not in validateURL, and that placement is the
// security property. Control runs after name resolution and before connect,
// on the concrete address the kernel is about to reach — so there is no
// second lookup for an attacker to race. Resolving a hostname during
// validation and then letting net/http resolve it again at dial time is a
// DNS-rebinding hole: the two answers can differ.
func guardedDialer(allowLoopback bool) *net.Dialer {
	return &net.Dialer{
		Timeout: dialTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			return checkDialAddress(address, allowLoopback)
		},
	}
}

// checkDialAddress refuses a resolved address in any RFC 6890 special-use
// range. address is always host:port with a literal IP at this point.
func checkDialAddress(address string, allowLoopback bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: unparseable dial address %q", ErrBlockedAddress, address)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: unparseable dial address %q", ErrBlockedAddress, address)
	}
	return CheckAddr(addr, allowLoopback)
}

// CheckAddr reports whether addr is an address this platform will connect to
// on behalf of a client-supplied URL, returning ErrBlockedAddress when it is
// not.
//
// This is the egress policy itself, exported so a second caller — ADR-0032's
// Client ID Metadata Document resolution in client-registry-service — reuses
// this table rather than deriving its own. Fetchers in this package apply it
// at dial time; see guardedDialer for why that is the only safe moment.
func CheckAddr(addr netip.Addr, allowLoopback bool) error {
	// Unmap first. netip's own predicates see through a 4-in-6 address,
	// but netip.Prefix.Contains does not — a v4 prefix never matches a
	// v4-mapped v6 address — so ::ffff:100.64.0.1 would walk straight
	// past every range in reservedPrefixes without this.
	addr = addr.Unmap()
	if addr.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("%w: %s is loopback", ErrBlockedAddress, addr)
	}
	if !isGloballyRoutable(addr) {
		return fmt.Errorf("%w: %s is a special-use address", ErrBlockedAddress, addr)
	}
	return nil
}

// reservedPrefixes are the RFC 6890 special-use ranges that netip.Addr has no
// predicate for. The ones it does cover — loopback, private, link-local,
// multicast, unspecified — are handled by isGloballyRoutable directly.
var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 carrier-grade NAT.
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments.
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 documentation (TEST-NET-1).
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking.
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2.
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3.
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved.
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation.
}

// isGloballyRoutable reports whether addr is an address a client's JWKS or
// metadata endpoint could legitimately live at — i.e. a public one.
//
// Fails closed: anything not recognised as globally routable is refused, the
// invalid zero Addr included.
func isGloballyRoutable(addr netip.Addr) bool {
	if !addr.IsValid() || isReservedKind(addr) {
		return false
	}
	return !inReservedPrefix(addr)
}

// isReservedKind covers the special-use classes netip answers directly.
// IsMulticast subsumes both link-local and interface-local multicast, so
// neither is listed again.
func isReservedKind(addr netip.Addr) bool {
	return addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsMulticast()
}

// inReservedPrefix reports whether addr falls in one of the ranges netip has
// no predicate for. The loop is bounded by reservedPrefixes, a package-level
// table, so it cannot grow with input.
func inReservedPrefix(addr netip.Addr) bool {
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// validateURL applies the syntax rules that can be decided without a network
// call. Address screening is deliberately not here — see guardedDialer.
func validateURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	if u.Host == "" {
		return fmt.Errorf("%w: %q has no host", ErrInvalidURL, raw)
	}
	// Userinfo smuggles a credential to a host the client picked; a
	// fragment is never sent on the wire, so its presence means the
	// stored value is not the thing that would be fetched.
	if u.User != nil {
		return fmt.Errorf("%w: %q carries userinfo", ErrInvalidURL, raw)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: %q carries a fragment", ErrInvalidURL, raw)
	}
	if !allowedScheme(u, allowLoopback) {
		return fmt.Errorf("%w: scheme %q is not allowed", ErrInvalidURL, u.Scheme)
	}
	return nil
}

// allowedScheme reports whether u's scheme is fetchable. https always is;
// http only for a loopback host, and only when loopback is permitted — which
// mirrors validateHTTPSURL in client-registry-service's registration path.
func allowedScheme(u *url.URL, allowLoopback bool) bool {
	if u.Scheme == "https" {
		return true
	}
	return allowLoopback && u.Scheme == "http" && isLoopbackHost(u.Hostname())
}

// isLoopbackHost reports whether host names the local machine, by name or by
// literal. The dial-time guard is still what enforces this; the check here
// only decides whether dropping TLS is acceptable for that host.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}
