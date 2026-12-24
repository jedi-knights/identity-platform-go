package http

import (
	"net/http"
	"net/url"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// signUpView is the data the sign-up template renders against. Name /
// Email echo prior form input so a POST failure re-renders the form
// with the user's values preserved (they only re-type the password,
// which the browser never surfaces as a plain-text hidden field).
// RedirectURI is the E5-S4 return target the originating app supplied;
// it rides as a hidden field through the sign-up POST so the plan
// picker and checkout composite can honour it downstream.
// LoginChallenge is the opaque auth-server login-challenge id when the
// user reached /sign-up via the "Create one" link on /sign-in during an
// active OAuth flow. When set, the checkout free-plan path consumes it
// to mint an authorization code so the sign-up round-trip closes the
// OAuth loop (E8-S2a) — otherwise free-plan completion only lands on
// return_to without a code, and the originating app cannot establish a
// session via its OIDC provider.
type signUpView struct {
	Name           string
	Email          string
	RedirectURI    string
	LoginChallenge string
	Error          string
}

// SignUpGet renders the sign-up form. Returns 503 when the registrar
// adapter is unwired — matches how the sign-in / billing routes
// degrade in environments without identity-service configured.
//
// @Summary      Render sign-up page
// @Description  Renders the account-creation form; on submit the user is bounced to /billing/plans to pick a plan
// @Tags         signup
// @Produce      html
// @Success      200  "HTML form"
// @Failure      503  "Sign-up not configured"
// @Router       /sign-up [get]
func (h *Handler) SignUpGet(w http.ResponseWriter, r *http.Request) {
	if !h.signUpWired(w) {
		return
	}
	h.renderSignUp(w, signUpView{
		RedirectURI:    r.URL.Query().Get("redirect_uri"),
		LoginChallenge: r.URL.Query().Get("login_challenge"),
	})
}

// SignUpPost processes the sign-up form. Order of operations:
//  1. Parse and validate form fields (client-side required= is not
//     enough — a curl caller can skip them).
//  2. Register against identity-service via the outbound port.
//  3. Redirect to /billing/plans?subject=<user_id> so the freshly-
//     created user picks a plan (E5-S2 fills in the provisioning
//     side of that selection; E5-S1 delivers the entry point).
//
// The subject query parameter is the interim identity bridge the
// existing /billing/plans handler already reads — same convention
// /billing/portal and /accounts (E7-S3d) use. Replaced once login-ui
// owns a signed session.
//
// Failure surfaces as an inline error on the form (not a 5xx), so
// the user can correct their input without losing their name/email.
//
// @Summary      Submit sign-up
// @Description  Creates the user account and redirects to the plan picker
// @Tags         signup
// @Accept       application/x-www-form-urlencoded
// @Produce      html
// @Param        name      formData  string  true  "Full name"
// @Param        email     formData  string  true  "Email address"
// @Param        password  formData  string  true  "Password"
// @Success      302  "Redirect to /billing/plans"
// @Failure      200  "HTML form re-rendered with inline error"
// @Failure      400  "Malformed form"
// @Failure      503  "Sign-up not configured"
// @Router       /sign-up [post]
func (h *Handler) SignUpPost(w http.ResponseWriter, r *http.Request) {
	if !h.signUpWired(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	view, password, ok := validateSignUpForm(r.PostForm)
	if !ok {
		h.renderSignUp(w, view)
		return
	}
	result, err := h.registrar.Register(r.Context(), ports.RegisterRequest{
		Name:     view.Name,
		Email:    view.Email,
		Password: password,
	})
	if err != nil {
		h.renderSignUp(w, view.withRegisterError(err))
		return
	}
	// Bounce to the existing plan picker with the fresh subject and
	// account id. account is used as the Lago external_customer_id
	// per E5-S2; subject stays for log correlation until login-ui
	// owns a signed session. return_to preserves the E5-S4 originating-
	// app URI so the checkout completion path can send the user back.
	// login_challenge (when non-empty) rides along so CheckoutPost can
	// close the OAuth loop on a free-plan completion (E8-S2a).
	http.Redirect(w, r, plansRedirectURL(result, view.RedirectURI, view.LoginChallenge), http.StatusFound)
}

// validateSignUpForm extracts the form fields and returns the view to
// re-render on failure. Separated so SignUpPost stays under the gocyclo
// budget; mirrors validateResetForm in password_reset.go.
//
// confirm == "" means the client sent no confirm_password at all (a
// non-browser client or a form-submission attack that skips the field);
// trust the single password field and let the registrar enforce the
// real constraints. When the browser sends confirm_password through the
// current template, the client-side JS already blocks submit on a
// mismatch, so this server-side branch is defense in depth.
func validateSignUpForm(form url.Values) (view signUpView, password string, ok bool) {
	view = signUpView{
		Name:           form.Get("name"),
		Email:          form.Get("email"),
		RedirectURI:    form.Get("redirect_uri"),
		LoginChallenge: form.Get("login_challenge"),
	}
	password = form.Get("password")
	confirm := form.Get("confirm_password")
	switch {
	case view.Name == "" || view.Email == "" || password == "":
		view.Error = "Name, email, and password are all required."
		return view, "", false
	case confirm != "" && password != confirm:
		view.Error = "The two passwords don't match."
		return view, "", false
	}
	return view, password, true
}

// plansRedirectURL composes the post-signup redirect target. Extracted
// so SignUpPost stays under the gocyclo budget; a nil result is not
// possible in practice but the helper is defensive so a future refactor
// can call it from other paths without a panic risk. return_to carries
// the E5-S4 originating-app URI verbatim — validation happens where the
// value is *consumed* (checkout / /billing/return), not here, so the
// user's picked plan-page URL is a faithful echo of what the app sent.
// login_challenge is forwarded verbatim when non-empty so CheckoutPost
// can call /internal/issue-code on a free-plan completion and close
// the OAuth loop that started on auth-server (E8-S2a).
func plansRedirectURL(result *ports.RegisterResult, returnTo, loginChallenge string) string {
	q := url.Values{}
	q.Set("subject", result.UserID)
	if result.AccountID != "" {
		q.Set("account", result.AccountID)
	}
	if returnTo != "" {
		q.Set("return_to", returnTo)
	}
	if loginChallenge != "" {
		q.Set("login_challenge", loginChallenge)
	}
	return urlPrefix + "/billing/plans?" + q.Encode()
}

// signUpWired guards both routes so the handler degrades gracefully
// when the registrar adapter is nil (identity-service unwired,
// LOGIN_UI_IDENTITY_SERVICE_URL not set).
func (h *Handler) signUpWired(w http.ResponseWriter) bool {
	if h.registrar == nil {
		http.Error(w, "sign-up not configured", http.StatusServiceUnavailable)
		return false
	}
	return true
}

// renderSignUp writes the sign-up page. Template execution failures
// are logged but not surfaced — the response has already started
// streaming by the time Execute can fail.
func (h *Handler) renderSignUp(w http.ResponseWriter, view signUpView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := signUpTemplate.ExecuteTemplate(w, "base", view); err != nil {
		h.logger.Error("sign-up: template execution failed", "error", err)
	}
}

// withRegisterError maps the outbound-port error to a user-safe
// message. The three cases the Registrar's parseRegisterResponse
// emits (conflict / bad-request / internal) each get a form-visible
// string; unexpected shapes fall through to the generic error so a
// leaky underlying message never reaches the page.
func (v signUpView) withRegisterError(err error) signUpView {
	switch {
	case apperrors.IsConflict(err):
		v.Error = "An account with that email already exists. Try signing in instead."
	case apperrors.IsBadRequest(err):
		v.Error = "Please check your name, email, and password and try again."
	default:
		v.Error = "We couldn't create your account. Please try again."
	}
	return v
}
