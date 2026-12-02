package http

import (
	"net/http"

	"github.com/jedi-knights/go-platform/httputil"

	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/ports"
)

// newChallenge builds a challenge from the metadata provider, so every
// WWW-Authenticate this service emits carries the RFC 9728 §5.1
// resource_metadata parameter. A nil provider yields the zero value, which
// emits no parameter — the standalone-dev fallback.
func newChallenge(metadata ports.ProtectedResourceMetadataProvider) challenge {
	if metadata == nil {
		return challenge{}
	}
	return challenge{metadataURL: metadata.MetadataURL()}
}

// ProtectedResourceMetadataHandler serves the RFC 9728 document (ADR-0031).
//
// Deliberately unauthenticated: the document exists to tell a client that has
// no token how to get one, so requiring a token would be self-defeating. It
// is registered on the mux ahead of the auth middleware, the same way
// GET /health already is.
type ProtectedResourceMetadataHandler struct {
	provider ports.ProtectedResourceMetadataProvider

	// wellKnownPath is the one path this handler will answer on. The route
	// is registered as a prefix so RFC 9728 §3.1's path-insertion shape
	// resolves, which means the handler also sees paths naming *other*
	// resources — those get a 404 rather than this resource's document.
	wellKnownPath string
}

// NewProtectedResourceMetadataHandler wires the handler around a provider. A
// nil provider panics — composition errors are loud at startup, and a caller
// with no provider should not register the route at all.
func NewProtectedResourceMetadataHandler(provider ports.ProtectedResourceMetadataProvider) *ProtectedResourceMetadataHandler {
	if provider == nil {
		panic("http: NewProtectedResourceMetadataHandler called with nil provider")
	}
	return &ProtectedResourceMetadataHandler{
		provider:      provider,
		wellKnownPath: provider.WellKnownPath(),
	}
}

// Get serves GET /.well-known/oauth-protected-resource[/<resource path>].
//
// @Summary      RFC 9728 protected resource metadata document
// @Description  Returns this resource server's OAuth 2.0 Protected Resource Metadata
// @Tags         metadata
// @Produce      json
// @Success      200  {object}  domain.ProtectedResourceMetadata
// @Failure      404  {object}  httputil.ErrorResponse
// @Router       /.well-known/oauth-protected-resource [get]
func (h *ProtectedResourceMetadataHandler) Get(w http.ResponseWriter, r *http.Request) {
	// A request under the well-known prefix but for a different path names a
	// resource this server does not host. Returning this resource's document
	// anyway would let a client bind a token to the wrong identifier, which
	// is exactly the confusion audience restriction exists to prevent.
	if r.URL.Path != h.wellKnownPath {
		http.NotFound(w, r)
		return
	}
	// Static for the lifetime of a deployment — every value comes from config
	// that cannot change without a restart, and the redeploy that changes one
	// is the event that invalidates the cache. Matches ADR-0012's choice for
	// authorization-server metadata and ADR-0008's for JWKS.
	w.Header().Set("Cache-Control", "public, max-age=3600")
	httputil.WriteJSON(w, http.StatusOK, h.provider.Metadata())
}
