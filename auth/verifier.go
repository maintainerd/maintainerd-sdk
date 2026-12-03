// Package auth is the SDK's identity component: it validates maintainerd
// system-Auth (IAM) tokens so any service or external app can enforce access
// the AWS-IAM way — the caller attaches a token (SDK Credentials), the callee
// verifies it here. Verification is a pure JWKS/JWT check; it needs only the
// Auth service's public JWKS URL, not a dependency on the Auth codebase.
package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Claims is the validated identity of a caller.
type Claims struct {
	Subject string
	// Tenant is Auth's tenant_id claim (the tenant UUID); a legacy "tenant" claim is
	// read only when tenant_id is absent.
	Tenant string
	// Scopes is the space-separated "scope" claim.
	Scopes []string
	// Permissions is the "permissions" array Auth mints from the caller's roles when
	// the token was requested for an API audience.
	Permissions []string
	Raw         jwt.MapClaims
}

// DefaultLeeway is the clock skew tolerated on exp/nbf/iat. Auth stamps nbf = iat =
// the issuing second and validates its own tokens with the same 30s.
const DefaultLeeway = 30 * time.Second

// Errors a caller can branch on. Every other verification failure is a plain error.
var (
	// ErrNoToken means the request carried no Bearer or DPoP credential.
	ErrNoToken = errors.New("auth: missing bearer token")
	// ErrNotAccessToken means a validly signed token that is not an access token
	// (an ID, refresh or back-channel logout token).
	ErrNotAccessToken = errors.New("auth: token is not an access token")
	// ErrDPoPBound means a DPoP-bound token (cnf.jkt) was presented without the
	// DPoP scheme and a valid proof (RFC 9449 §7.1).
	ErrDPoPBound = errors.New("auth: DPoP-bound token requires the DPoP scheme and a valid proof")
)

// ReplayCache is a DPoP proof replay guard shared between replicas (for example
// Redis SET NX with an expiry). Store must atomically record id until exp and
// report whether it was new; an error refuses the proof.
type ReplayCache interface {
	Store(ctx context.Context, id string, exp time.Time) (fresh bool, err error)
}

// Verifier validates Auth access tokens against Auth's JWKS. Keys are cached and
// refetched on rotation (see jwksCache).
type Verifier struct {
	// Leeway is the clock skew tolerated on exp/nbf/iat; NewVerifier sets
	// DefaultLeeway. Change it before the verifier is shared between goroutines.
	Leeway time.Duration
	// ReplayCache, when set, records DPoP proofs instead of the per-process map, so
	// replicas share one replay guard. Set it before the verifier is shared.
	ReplayCache ReplayCache
	// ExpectedTenant, when set, refuses tokens whose tenant_id claim is missing or
	// differs: Auth signs every tenant's tokens with one key and issuer. Set it
	// before the verifier is shared.
	ExpectedTenant string

	jwks     *jwksCache
	issuer   string
	audience string

	proofsMu sync.Mutex
	proofs   map[string]time.Time // seen DPoP proof thumbprint:jti → expiry (replay guard)
}

// NewVerifier builds a Verifier for Auth's access tokens. issuer (Auth's
// APP_PUBLIC_HOSTNAME, the discovery "issuer") and audience (this API's identifier)
// are required: Auth signs every tenant's and every client's tokens with one key, so
// without them any token Auth ever issued would pass.
//
// The first JWKS fetch happens here; if Auth is not up yet that is tolerated and the
// keys are fetched on the first token (retried at most every 10s). Ready reports
// whether keys are loaded.
func NewVerifier(ctx context.Context, jwksURL, issuer, audience string) (*Verifier, error) {
	if jwksURL == "" || strings.TrimSpace(issuer) == "" || strings.TrimSpace(audience) == "" {
		return nil, errors.New("auth: jwksURL, issuer and audience are all required")
	}
	if u, err := url.Parse(jwksURL); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("auth: invalid jwksURL %q", jwksURL)
	}
	jwks := &jwksCache{url: jwksURL, hc: &http.Client{Timeout: 5 * time.Second}}
	jwks.mu.Lock()
	_ = jwks.refreshLocked(ctx)
	jwks.mu.Unlock()
	return &Verifier{Leeway: DefaultLeeway, jwks: jwks, issuer: issuer, audience: audience}, nil
}

// Verify validates a token presented with the Bearer scheme and returns its claims.
// A DPoP-bound token is refused here; use VerifyRequest (or Middleware) for those.
func (v *Verifier) Verify(token string) (*Claims, error) {
	c, err := v.verifyAccessToken(token)
	if err != nil {
		return nil, err
	}
	if _, bound := c.Raw["cnf"]; bound {
		return nil, ErrDPoPBound
	}
	return c, nil
}

// VerifyRequest validates the credential on an HTTP request: "Bearer <token>", or
// "DPoP <token>" plus a DPoP proof header bound to that token and this request
// (RFC 9449 §4.3, §7.1).
func (v *Verifier) VerifyRequest(r *http.Request) (*Claims, error) {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	token = strings.TrimSpace(token)
	switch {
	case token == "":
		return nil, ErrNoToken
	case strings.EqualFold(scheme, "Bearer"):
		return v.Verify(token)
	case strings.EqualFold(scheme, "DPoP"):
		c, err := v.verifyAccessToken(token)
		if err != nil {
			return nil, err
		}
		if err := v.checkDPoPProof(r, token, c.Raw); err != nil {
			return nil, err
		}
		return c, nil
	}
	return nil, ErrNoToken
}

func (v *Verifier) verifyAccessToken(token string) (*Claims, error) {
	parsed, err := jwt.Parse(token, func(t *jwt.Token) (any, error) {
		// RFC 9068 §4: Auth types every access token at+jwt; ID, refresh and logout
		// tokens are signed with the same key but typed JWT.
		if typ, _ := t.Header["typ"].(string); !strings.EqualFold(typ, "at+jwt") && !strings.EqualFold(typ, "application/at+jwt") {
			return nil, ErrNotAccessToken
		}
		kid, _ := t.Header["kid"].(string)
		return v.jwks.key(context.Background(), kid)
	},
		jwt.WithValidMethods([]string{"RS256", "PS256", "ES256"}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(v.Leeway),
	)
	if err != nil {
		return nil, err
	}
	mc, ok := parsed.Claims.(jwt.MapClaims)
	if !ok || !parsed.Valid {
		return nil, errors.New("auth: invalid token")
	}
	// Defence in depth on top of typ: the same rule as Auth's IsAccessTokenType.
	if tt, _ := mc["token_type"].(string); tt != "access_token" && tt != "DPoP" {
		return nil, ErrNotAccessToken
	}
	if v.ExpectedTenant != "" {
		if tid, _ := mc["tenant_id"].(string); tid != v.ExpectedTenant {
			return nil, errors.New("auth: tenant mismatch")
		}
	}
	c := &Claims{Raw: mc}
	c.Subject, _ = mc["sub"].(string)
	if c.Tenant, _ = mc["tenant_id"].(string); c.Tenant == "" {
		c.Tenant, _ = mc["tenant"].(string)
	}
	if scope, _ := mc["scope"].(string); scope != "" {
		c.Scopes = strings.Fields(scope)
	}
	if perms, ok := mc["permissions"].([]any); ok {
		for _, p := range perms {
			if s, ok := p.(string); ok && s != "" {
				c.Permissions = append(c.Permissions, s)
			}
		}
	}
	return c, nil
}

// DPoP proof freshness, matching Auth's own validator (internal/platform/dpop).
const (
	dpopProofMaxAge = 5 * time.Minute
	dpopProofSkew   = 30 * time.Second
)

func (v *Verifier) checkDPoPProof(r *http.Request, token string, claims jwt.MapClaims) error {
	cnf, _ := claims["cnf"].(map[string]any)
	jkt, _ := cnf["jkt"].(string)
	proofs := r.Header.Values("DPoP")
	if jkt == "" || len(proofs) != 1 {
		return ErrDPoPBound
	}
	var key jwk
	parsed, err := jwt.Parse(proofs[0], func(t *jwt.Token) (any, error) {
		if typ, _ := t.Header["typ"].(string); typ != "dpop+jwt" {
			return nil, errors.New("auth: DPoP proof typ must be dpop+jwt")
		}
		raw, _ := json.Marshal(t.Header["jwk"])
		if err := json.Unmarshal(raw, &key); err != nil {
			return nil, errors.New("auth: DPoP proof has no jwk")
		}
		return key.publicKey()
	}, jwt.WithValidMethods([]string{"RS256", "PS256", "ES256"}))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDPoPBound, err)
	}
	mc, _ := parsed.Claims.(jwt.MapClaims)
	jti, _ := mc["jti"].(string)
	htm, _ := mc["htm"].(string)
	htu, _ := mc["htu"].(string)
	ath, _ := mc["ath"].(string)
	iat, _ := mc.GetIssuedAt()
	sum := sha256.Sum256([]byte(token))
	switch {
	case key.thumbprint() != jkt:
		return fmt.Errorf("%w: proof key does not match cnf.jkt", ErrDPoPBound)
	case jti == "" || iat == nil:
		return fmt.Errorf("%w: proof lacks jti or iat", ErrDPoPBound)
	case !strings.EqualFold(htm, r.Method) || !htuMatches(htu, r):
		return fmt.Errorf("%w: proof htm/htu do not match the request", ErrDPoPBound)
	case time.Since(iat.Time) > dpopProofMaxAge || time.Until(iat.Time) > dpopProofSkew:
		return fmt.Errorf("%w: proof is stale or from the future", ErrDPoPBound)
	case ath != base64.RawURLEncoding.EncodeToString(sum[:]):
		return fmt.Errorf("%w: proof ath does not match the token", ErrDPoPBound)
	}
	return v.markProofUsed(r.Context(), jkt+":"+jti)
}

// markProofUsed rejects a proof seen before inside its freshness window, in
// ReplayCache when set, else in a per-process map.
func (v *Verifier) markProofUsed(ctx context.Context, id string) error {
	if v.ReplayCache != nil {
		fresh, err := v.ReplayCache.Store(ctx, id, time.Now().Add(dpopProofMaxAge+dpopProofSkew))
		if err != nil {
			return fmt.Errorf("%w: replay cache: %v", ErrDPoPBound, err)
		}
		if !fresh {
			return fmt.Errorf("%w: proof replayed", ErrDPoPBound)
		}
		return nil
	}
	v.proofsMu.Lock()
	defer v.proofsMu.Unlock()
	now := time.Now()
	if v.proofs == nil {
		v.proofs = map[string]time.Time{}
	}
	if exp, seen := v.proofs[id]; seen && now.Before(exp) {
		return fmt.Errorf("%w: proof replayed", ErrDPoPBound)
	}
	for k, exp := range v.proofs {
		if now.After(exp) {
			delete(v.proofs, k)
		}
	}
	v.proofs[id] = now.Add(dpopProofMaxAge + dpopProofSkew)
	return nil
}

// htuMatches compares the proof's htu with the request URL, ignoring query and
// fragment (RFC 9449 §4.3). The scheme comes from TLS or X-Forwarded-Proto, so a
// TLS-terminating proxy in front of the service still matches.
func htuMatches(htu string, r *http.Request) bool {
	u, err := url.Parse(htu)
	if err != nil {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ","); p != "" {
		scheme = strings.TrimSpace(p)
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	return strings.EqualFold(u.Scheme, scheme) && strings.EqualFold(u.Host, r.Host) && path == r.URL.Path
}

// HasScope reports whether the "scope" claim carries scope. Scope is what the client
// was allowed to ask for (client delegation), not what the caller holds; use
// HasPermission for an entitlement check (ECO-019).
func (c *Claims) HasScope(scope string) bool { return contains(c.Scopes, scope) }

// HasPermission reports whether the "permissions" claim (role- and client-granted,
// resolved by Auth for this API's audience) carries perm.
func (c *Claims) HasPermission(perm string) bool { return contains(c.Permissions, perm) }

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// HasAnyScope reports whether the token carries at least one of the scopes.
func (c *Claims) HasAnyScope(scopes ...string) bool {
	for _, s := range scopes {
		if c.HasScope(s) {
			return true
		}
	}
	return false
}

type ctxKey struct{}

// FromContext returns the Claims placed by Middleware, if any.
func FromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(ctxKey{}).(*Claims)
	return c, ok
}

// Middleware is an HTTP guard: it requires a valid system-Auth token (Bearer, or
// DPoP with a proof) and puts the Claims in the request context. This is the PEP —
// the enforcement point that makes "attached services are governed by system Auth
// (IAM)" real. Errors follow RFC 6750 §3.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := v.VerifyRequest(r)
		if errors.Is(err, ErrNoToken) {
			writeAuthError(w, http.StatusUnauthorized, `Bearer`, "missing bearer token")
			return
		}
		if err != nil {
			writeAuthError(w, http.StatusUnauthorized, `Bearer error="invalid_token"`, "invalid token")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, claims)))
	})
}

// RequireScope wraps a handler so it runs only when the verified token (placed
// by Middleware) carries the given scope; otherwise it 403s. Chain it after
// Middleware: v.Middleware(auth.RequireScope("orders:read", handler)).
func RequireScope(scope string, next http.Handler) http.Handler {
	return require(func(c *Claims) bool { return c.HasScope(scope) }, scope, next)
}

// RequirePermission is RequireScope for the "permissions" claim: the check to use
// for authorization, since only Auth-resolved permissions say what the caller holds.
func RequirePermission(perm string, next http.Handler) http.Handler {
	return require(func(c *Claims) bool { return c.HasPermission(perm) }, perm, next)
}

func require(ok func(*Claims) bool, name string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, found := FromContext(r.Context())
		if !found || !ok(claims) {
			writeAuthError(w, http.StatusForbidden, `Bearer error="insufficient_scope", scope="`+name+`"`, "insufficient scope")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeAuthError(w http.ResponseWriter, status int, challenge, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", challenge)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + msg + `"}` + "\n"))
}

// Ready reports whether the verifier holds at least one of Auth's keys, fetching them
// (at most every 10s) while it holds none. Wire it into readiness probes: until it is
// true every token is refused.
func (v *Verifier) Ready() bool { return v.jwks.ready() }
