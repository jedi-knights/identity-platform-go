package application

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jedi-knights/go-platform/apperrors"
	"github.com/jedi-knights/go-platform/audit"

	"github.com/ocrosby/identity-platform-go/services/identity-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/identity-service/internal/ports"
)

// AuthService handles user authentication and registration.
//
// The service is the chokepoint for user identity actions and therefore
// the natural emission point for the user_authenticated and
// user_registered audit events (ADR-0018 + ADR-0019). Audit is wired via
// [AuthService.WithAudit]; when audit is not configured the service uses
// a no-op emitter that always succeeds, preserving backwards
// compatibility for tests and adapters that pre-date the audit feature.
type AuthService struct {
	userRepo domain.UserRepository
	hasher   domain.PasswordHasher

	emitter      audit.Emitter
	service      string
	entitlements ports.EntitlementsAccountCreator
}

// noopEntitlements is the default EntitlementsAccountCreator when no real
// adapter is wired. Register calls succeed and RegisterResponse.AccountID
// comes back empty — mirrors the fallback pattern for auth-server /
// login-ui outbound ports when their upstream URL env var is unset.
type noopEntitlements struct{}

func (noopEntitlements) CreatePersonalAccount(_ context.Context, _, _ string) (string, error) {
	return "", nil
}

func (noopEntitlements) AutoProvisionDefaultPlans(_ context.Context, _ string) error {
	return nil
}

// NewAuthService creates an AuthService with the given user repository and password hasher.
// The returned service uses a no-op audit emitter and a no-op
// entitlements creator; call [AuthService.WithAudit] /
// [AuthService.WithEntitlements] to wire real implementations at
// composition time.
func NewAuthService(userRepo domain.UserRepository, hasher domain.PasswordHasher) *AuthService {
	return &AuthService{
		userRepo:     userRepo,
		hasher:       hasher,
		emitter:      audit.New(audit.NoopSink{}),
		service:      "identity-service",
		entitlements: noopEntitlements{},
	}
}

// WithEntitlements configures the outbound port to entitlements-service
// (E7-S1c). creator must be non-nil. Returns the receiver so
// composition-root construction chains cleanly.
//
// When the container has no entitlements URL configured, the composition
// root should NOT call WithEntitlements — the default no-op stays in
// place and Register succeeds with an empty AccountID.
func (s *AuthService) WithEntitlements(creator ports.EntitlementsAccountCreator) *AuthService {
	if creator == nil {
		panic("application: WithEntitlements called with nil creator")
	}
	s.entitlements = creator
	return s
}

// WithAudit configures the service's audit emitter and service name.
// Returns the receiver to allow chained construction at the composition
// root. emitter must be non-nil. service is used as Event.Service on
// every emitted user_authenticated and user_registered event.
//
// Per ADR-0019 these are paid events for accounting purposes — a
// durable-sink failure surfaces to the caller and the request fails so
// the meter cannot have gaps.
func (s *AuthService) WithAudit(emitter audit.Emitter, service string) *AuthService {
	if emitter == nil {
		panic("application: WithAudit called with nil emitter")
	}
	s.emitter = emitter
	if service != "" {
		s.service = service
	}
	return s
}

// Login verifies credentials and returns the user's identity on success.
// Returns ErrCodeBadRequest for missing fields, ErrCodeUnauthorized for invalid
// credentials, and ErrCodeForbidden when the account is disabled.
//
// On authentication failure (wrong password, unknown user, disabled account)
// a user_authentication_failed audit event is emitted before the error
// returns. Emit failures on the failure path are logged-and-swallowed —
// dropping the audit here would double-fail an already-failed request. On
// the success path emit failures still surface (a missed paid-event is worse
// than a duplicate-fail response).
func (s *AuthService) Login(ctx context.Context, req domain.LoginRequest) (*domain.LoginResponse, error) {
	if err := validateLoginRequest(req); err != nil {
		return nil, err
	}
	user, err := s.authenticate(ctx, req)
	if err != nil {
		_ = s.emitUserAuthenticationFailed(ctx, req.Email, user, err)
		return nil, err
	}
	if err := s.emitUserAuthenticated(ctx, user); err != nil {
		return nil, err
	}
	return &domain.LoginResponse{
		UserID: user.ID,
		Email:  user.Email,
		Name:   user.Name,
	}, nil
}

// validateLoginRequest enforces the shape rules at the wire boundary so
// the strategy proper never inspects empty inputs.
func validateLoginRequest(req domain.LoginRequest) error {
	if req.Email == "" || req.Password == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "email and password are required")
	}
	return nil
}

// authenticate resolves the user by email and verifies the password.
// Returns ErrCodeUnauthorized on missing-user or bad-password (the two
// cases collapse so callers cannot probe email existence) and
// ErrCodeForbidden when the account is disabled.
//
// On failure the resolved user (if any) is returned alongside the error
// so the caller can populate audit-event context (SubjectID) — the caller
// MUST NOT use the returned user for authorization decisions on the error
// path, only for observability. On the unknown-email path user is nil,
// which is the audit-event's signal that the email did not match any
// account (see classifyLoginFailure).
func (s *AuthService) authenticate(ctx context.Context, req domain.LoginRequest) (*domain.User, error) {
	user, err := s.userRepo.FindByEmail(ctx, req.Email)
	if err != nil {
		if apperrors.IsNotFound(err) {
			return nil, apperrors.New(apperrors.ErrCodeUnauthorized, "invalid credentials")
		}
		return nil, fmt.Errorf("looking up user: %w", err)
	}
	if !user.Active {
		return user, apperrors.New(apperrors.ErrCodeForbidden, "account is disabled")
	}
	if err := s.hasher.Compare(user.PasswordHash, req.Password); err != nil {
		return user, apperrors.New(apperrors.ErrCodeUnauthorized, "invalid credentials")
	}
	return user, nil
}

// emitUserAuthenticationFailed emits the ADR-0018 user_authentication_failed
// event on any login failure path (wrong password, unknown user, disabled
// account). SubjectID is set only when the user was successfully resolved
// before the failure — an unknown-email attempt has no subject to attribute,
// and revealing that the email was unrecognized to a downstream consumer
// would defeat the enumeration defense.
//
// Reason discriminates the failure class for forensics:
//   - "user_not_found"    — no user with the supplied email
//   - "account_disabled"  — user exists but Active == false
//   - "invalid_password"  — user exists but the password did not match
//   - "credential_check_failed" — repository / hasher infrastructure error
func (s *AuthService) emitUserAuthenticationFailed(ctx context.Context, email string, user *domain.User, cause error) error {
	subjectID := ""
	if user != nil {
		subjectID = user.ID
	}
	attrs := map[string]any{"email": email}
	if err := s.emitter.Emit(ctx, audit.Event{
		EventType: "user_authentication_failed",
		Service:   s.service,
		ActorType: audit.ActorTypeUser,
		// ActorID is the attempted email, not user.ID — the actor is who
		// tried to authenticate, and that identity is only knowable via
		// what they supplied. SubjectID is the resolved user (if any),
		// distinct from actor for the unknown-email case.
		ActorID:        email,
		SubjectID:      subjectID,
		Resource:       "endpoint:authenticate",
		ResourceKind:   audit.ResourceKindEndpoint,
		ResourceID:     "authenticate",
		ResourceParent: s.service,
		ResourcePath:   s.service + "/endpoint/authenticate",
		Action:         "authenticate",
		Decision:       audit.DecisionDeny,
		Reason:         classifyLoginFailure(cause, user != nil),
		Attrs:          attrs,
	}); err != nil {
		return fmt.Errorf("audit emit (user_authentication_failed): %w", err)
	}
	return nil
}

// classifyLoginFailure maps an authenticate() error and whether the user
// was resolved into a stable reason string for the audit event.
// Unrecognized errors fall back to "credential_check_failed" so an
// infrastructure error is not miscategorized as an attack.
//
// authenticate() collapses "user not found" and "wrong password" into a
// single Unauthorized error message (email-enumeration defense). The
// discriminator here is whether user was resolved before the failure: nil
// means the FindByEmail miss, non-nil means the password check failed.
func classifyLoginFailure(err error, userResolved bool) string {
	if err == nil {
		return ""
	}
	var appErr *apperrors.AppError
	if !errors.As(err, &appErr) {
		return "credential_check_failed"
	}
	switch appErr.Code() {
	case apperrors.ErrCodeUnauthorized:
		if userResolved {
			return "invalid_password"
		}
		return "user_not_found"
	case apperrors.ErrCodeForbidden:
		return "account_disabled"
	default:
		return "credential_check_failed"
	}
}

// emitUserAuthenticated emits the ADR-0018 user_authenticated event.
// Per ADR-0019 this is a paid event for accounting purposes — a
// durable-sink failure surfaces to the caller so the meter cannot have
// gaps.
func (s *AuthService) emitUserAuthenticated(ctx context.Context, user *domain.User) error {
	if err := s.emitter.Emit(ctx, audit.Event{
		EventType:      "user_authenticated",
		Service:        s.service,
		ActorType:      audit.ActorTypeUser,
		ActorID:        user.ID,
		SubjectID:      user.ID,
		Resource:       "endpoint:authenticate",
		ResourceKind:   audit.ResourceKindEndpoint,
		ResourceID:     "authenticate",
		ResourceParent: s.service,
		ResourcePath:   s.service + "/endpoint/authenticate",
		Action:         "authenticate",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"email":          user.Email,
			"email_verified": user.IsEmailVerified(),
		},
	}); err != nil {
		return fmt.Errorf("audit emit (user_authenticated): %w", err)
	}
	return nil
}

// Register creates a new user account with a bcrypt-hashed password.
// Returns ErrCodeBadRequest for missing fields and ErrCodeConflict if the email
// is already registered.
func (s *AuthService) Register(ctx context.Context, req domain.RegisterRequest) (*domain.RegisterResponse, error) {
	if err := validateRegisterRequest(req); err != nil {
		return nil, err
	}
	if err := s.assertEmailAvailable(ctx, req.Email); err != nil {
		return nil, err
	}
	user, err := s.buildUser(req)
	if err != nil {
		return nil, err
	}
	if err := s.userRepo.Save(ctx, user); err != nil {
		return nil, fmt.Errorf("saving user: %w", err)
	}
	if err := s.emitUserRegistered(ctx, user); err != nil {
		return nil, err
	}
	accountID, err := s.entitlements.CreatePersonalAccount(ctx, user.ID, user.Email)
	if err != nil {
		return nil, fmt.Errorf("creating personal account: %w", err)
	}
	// Auto-provision any catalog plans flagged for signup activation
	// (currently: aurora-pro, trial starts now). Non-fatal — a
	// entitlements-service hiccup here must not block signup; the
	// account exists, the user can sign in, and a later token-
	// issuance claim-enrichment pass reads whatever ended up in
	// account_plans. The entitlements-service side emits a
	// plan_activated audit event on success, so the observable trace
	// is there without identity-service needing its own log.
	_ = s.entitlements.AutoProvisionDefaultPlans(ctx, user.ID)
	return &domain.RegisterResponse{
		UserID:    user.ID,
		Email:     user.Email,
		Name:      user.Name,
		AccountID: accountID,
	}, nil
}

// validateRegisterRequest enforces the shape rules at the wire boundary.
func validateRegisterRequest(req domain.RegisterRequest) error {
	if req.Email == "" || req.Password == "" || req.Name == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "email, password, and name are required")
	}
	return nil
}

// emitUserRegistered emits the ADR-0018 user_registered event for a
// newly created user. Per ADR-0019 a durable-sink failure fails the
// request so the meter cannot have gaps.
func (s *AuthService) emitUserRegistered(ctx context.Context, user *domain.User) error {
	if err := s.emitter.Emit(ctx, audit.Event{
		EventType:      "user_registered",
		Service:        s.service,
		ActorType:      audit.ActorTypeUser,
		ActorID:        user.ID,
		SubjectID:      user.ID,
		Resource:       "endpoint:register",
		ResourceKind:   audit.ResourceKindEndpoint,
		ResourceID:     "register",
		ResourceParent: s.service,
		ResourcePath:   s.service + "/endpoint/register",
		Action:         "register",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"email": user.Email,
		},
	}); err != nil {
		return fmt.Errorf("audit emit (user_registered): %w", err)
	}
	return nil
}

// GetUserClaims returns the OIDC claim projection for the user with the
// given subject ID. ADR-0010's auth-server /userinfo endpoint and ID-token
// issuer both call this through the UserClaimsProvider port; the response
// shape mirrors OIDC Core §5.1.
//
// Identity-service is intentionally OIDC-scope-agnostic — it returns the
// full claim set on every call and lets auth-server filter by what the
// access token's scopes permit. Keeping scope-aware filtering at the auth
// boundary preserves the "identity-service does not understand OAuth"
// rule from CLAUDE.md.
//
// Returns ErrCodeNotFound when no user has the supplied ID.
func (s *AuthService) GetUserClaims(ctx context.Context, userID string) (*domain.UserClaims, error) {
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("fetching user: %w", err)
	}
	return &domain.UserClaims{
		Subject:       user.ID,
		Email:         user.Email,
		EmailVerified: user.IsEmailVerified(),
		Name:          user.Name,
		UpdatedAt:     user.UpdatedAt,
	}, nil
}

// assertEmailAvailable returns an error if the email is already taken or if
// the repository check fails for a reason other than "not found".
func (s *AuthService) assertEmailAvailable(ctx context.Context, email string) error {
	existing, err := s.userRepo.FindByEmail(ctx, email)
	if err != nil && !apperrors.IsNotFound(err) {
		return fmt.Errorf("checking existing user: %w", err)
	}
	if existing != nil {
		return apperrors.New(apperrors.ErrCodeConflict, "email already registered")
	}
	return nil
}

// buildUser creates a new User value from a RegisterRequest by hashing the
// password and generating a random ID. Separating this keeps Register's
// cyclomatic complexity within bounds.
func (s *AuthService) buildUser(req domain.RegisterRequest) (*domain.User, error) {
	hash, err := s.hasher.Hash(req.Password)
	if err != nil {
		return nil, fmt.Errorf("hashing password: %w", err)
	}

	id, err := generateID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate user id: %w", err)
	}

	now := time.Now()
	return &domain.User{
		ID:           id,
		Email:        req.Email,
		PasswordHash: hash,
		Name:         req.Name,
		CreatedAt:    now,
		UpdatedAt:    now,
		Active:       true,
	}, nil
}

func generateID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating id: %w", err)
	}
	return hex.EncodeToString(b), nil
}
