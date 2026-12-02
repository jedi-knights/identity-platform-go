package ports

import (
	"context"

	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/domain"
)

// ResourceLister lists all resources.
type ResourceLister interface {
	ListResources(ctx context.Context) ([]*domain.Resource, error)
}

// ResourceGetter gets a resource by ID.
type ResourceGetter interface {
	GetResource(ctx context.Context, id string) (*domain.Resource, error)
}

// ResourceCreator creates a new resource.
type ResourceCreator interface {
	CreateResource(ctx context.Context, req domain.CreateResourceRequest) (*domain.Resource, error)
}

// ProtectedResourceMetadataProvider supplies the RFC 9728 metadata document
// and the URLs derived from this service's resource identifier (ADR-0031).
//
// The HTTP layer depends on this interface rather than on
// application.ProtectedResourceMetadataProvider directly, so the handler and
// the challenge-building helper can be exercised against a stub that needs no
// valid resource identifier.
//
// MetadataURL is what the WWW-Authenticate `resource_metadata` parameter
// carries; WellKnownPath is the route the document is served from. Both come
// from the same identifier, so they cannot name different documents.
type ProtectedResourceMetadataProvider interface {
	Metadata() *domain.ProtectedResourceMetadata
	WellKnownPath() string
	MetadataURL() string
}
