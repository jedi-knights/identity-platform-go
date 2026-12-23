package http

import "strings"

// urlPrefix is the live PORTAL_BASE_PATH value. SetURLPrefix writes it
// once at composition-root startup; template renders and URL builders
// read it afterward. The write-once, read-afterward ordering is
// guaranteed by the fact that no HTTP handler can run before
// container.Build completes.
//
// Zero value ("") produces the pre-apex-mount behavior — every
// generated URL and template href is unchanged. Flipping
// PORTAL_BASE_PATH to "/portal" at cutover rewires every emitted path
// without a code deploy.
//
// See jedi-knights/architecture docs/portal-on-apex.md for the Phase 1
// trajectory this plumbing implements.
var urlPrefix string

// SetURLPrefix stores the portal base path for the funcmap and the
// Go URL builders to use. Trailing slash is normalized off so callers
// can safely pass "/portal", "/portal/", or "" interchangeably.
func SetURLPrefix(p string) {
	urlPrefix = strings.TrimRight(p, "/")
}

// URLPrefix returns the currently-configured portal base path. Used by
// the Go URL builders (plansRedirectURL, billingPortalHref) and by the
// password-reset cookie Path. Returned value has no trailing slash.
func URLPrefix() string {
	return urlPrefix
}

// sessionCookieDomain is the domain to stamp on cookies that need to
// cross the apex (reset-challenge today, future session cookies).
// Zero value ("") leaves Domain unset — the browser scopes the cookie
// to the exact origin that set it, which is the correct behavior for
// the pre-apex-mount jk-login-ui.fly.dev deploy.
var sessionCookieDomain string

// SetSessionCookieDomain stores the domain used for cross-apex cookies.
// Called once at startup from the composition root with the value of
// LOGIN_UI_SERVER_SESSION_COOKIE_DOMAIN. At apex cutover this becomes
// "jedi-knights.tech"; before that it stays empty.
func SetSessionCookieDomain(d string) {
	sessionCookieDomain = d
}

// SessionCookieDomain returns the configured cookie Domain attribute.
// Empty string means "browser default" (origin-scoped).
func SessionCookieDomain() string {
	return sessionCookieDomain
}
