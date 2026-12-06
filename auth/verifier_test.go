package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer   = "https://identity-api.auth.maintainerd.local"
	testAudience = "orders-api"
)

var testKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}()

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// jwksServer publishes testKey the way Auth does: no "alg", since a tenant may sign
// RS256 or PS256 with it. down makes it answer 503 (auth not up yet).
func jwksServer(t *testing.T, down *atomic.Bool) string {
	t.Helper()
	body := `{"keys":[{"kty":"RSA","use":"sig","kid":"k1","n":"` +
		b64(testKey.N.Bytes()) + `","e":"` + b64(big.NewInt(int64(testKey.E)).Bytes()) + `"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down != nil && down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func newTestVerifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := NewVerifier(context.Background(), jwksServer(t, nil), testIssuer, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// accessClaims mirrors maintainerd-auth jwt.GenerateAccessTokenWithOptionsContext.
func accessClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"sub": "user-1", "aud": testAudience, "iss": testIssuer,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"jti": "j1", "scope": "openid", "token_type": "access_token", "client_id": "c1",
		"tenant_id": "6f1c2a8e-0000-4000-8000-000000000001", "permissions": []string{"orders:write"},
	}
}

// mint signs an access token the way Auth does (typ at+jwt); mintTyp sets another typ.
func mint(t *testing.T, m jwt.SigningMethod, c jwt.MapClaims) string {
	t.Helper()
	return mintTyp(t, m, c, "at+jwt")
}

func mintTyp(t *testing.T, m jwt.SigningMethod, c jwt.MapClaims, typ string) string {
	t.Helper()
	tok := jwt.NewWithClaims(m, c)
	tok.Header["kid"] = "k1"
	tok.Header["typ"] = typ
	s, err := tok.SignedString(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func with(c jwt.MapClaims, kv ...any) jwt.MapClaims {
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return c
}

// ECO-003: issuer and audience are mandatory.
func TestNewVerifierRequiresIssuerAndAudience(t *testing.T) {
	url := jwksServer(t, nil)
	for _, tc := range [][2]string{{"", testAudience}, {testIssuer, ""}, {"", ""}} {
		if _, err := NewVerifier(context.Background(), url, tc[0], tc[1]); err == nil {
			t.Errorf("NewVerifier(issuer=%q, audience=%q) = nil error, want error", tc[0], tc[1])
		}
	}
}

func TestVerify(t *testing.T) {
	v := newTestVerifier(t)
	now := time.Now()
	cases := []struct {
		name   string
		method jwt.SigningMethod
		claims jwt.MapClaims
		ok     bool
	}{
		{"access token", jwt.SigningMethodRS256, accessClaims(), true},
		{"PS256 token, JWK without alg (TOK-011)", jwt.SigningMethodPS256, accessClaims(), true},
		{"other audience (ECO-003)", jwt.SigningMethodRS256, with(accessClaims(), "aud", "billing-api"), false},
		{"other issuer (ECO-003)", jwt.SigningMethodRS256, with(accessClaims(), "iss", "https://evil"), false},
		{"no exp (ECO-003)", jwt.SigningMethodRS256, with(accessClaims(), "exp", nil), false},
		{"refresh token (ECO-009)", jwt.SigningMethodRS256, with(accessClaims(), "token_type", "refresh_token"), false},
		{"id token (ECO-009)", jwt.SigningMethodRS256, with(accessClaims(), "token_type", "id_token"), false},
		{"logout token, no token_type (ECO-009)", jwt.SigningMethodRS256,
			with(accessClaims(), "token_type", nil, "events", map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}), false},
		{"nbf 5s ahead, inside leeway (ECO-011)", jwt.SigningMethodRS256, with(accessClaims(), "nbf", now.Add(5*time.Second).Unix(), "iat", now.Add(5*time.Second).Unix()), true},
		{"nbf 120s ahead (ECO-011)", jwt.SigningMethodRS256, with(accessClaims(), "nbf", now.Add(120*time.Second).Unix()), false},
		{"DPoP-bound token as plain Bearer (ECO-033)", jwt.SigningMethodRS256,
			with(accessClaims(), "token_type", "DPoP", "cnf", map[string]any{"jkt": "abc"}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(mint(t, tc.method, tc.claims))
			if (err == nil) != tc.ok {
				t.Fatalf("Verify err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
	// ECO-009: RFC 9068 explicit typing. An ID token carries Auth's access-token
	// token_type only if forged that way, but its header still says JWT.
	for typ, ok := range map[string]bool{"at+jwt": true, "application/at+JWT": true, "JWT": false, "": false} {
		t.Run("typ "+typ, func(t *testing.T) {
			if _, err := v.Verify(mintTyp(t, jwt.SigningMethodRS256, accessClaims(), typ)); (err == nil) != ok {
				t.Fatalf("Verify(typ %q) err = %v, want ok=%v", typ, err, ok)
			}
		})
	}
}

// ECO-008: the claims Auth actually mints are the ones the SDK reads.
func TestVerifyMapsMintedClaims(t *testing.T) {
	c, err := newTestVerifier(t).Verify(mint(t, jwt.SigningMethodRS256, accessClaims()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Tenant != "6f1c2a8e-0000-4000-8000-000000000001" {
		t.Errorf("Tenant = %q, want the tenant_id claim", c.Tenant)
	}
	if !c.HasPermission("orders:write") {
		t.Error("HasPermission(orders:write) = false for a role-granted permission")
	}
	if c.HasScope("orders:write") || c.HasPermission("openid") {
		t.Error("scope and permissions must not be mixed (ECO-019)")
	}
}

// MTN-002: ExpectedTenant pins a resource server to one tenant; unset accepts any.
func TestVerifyExpectedTenant(t *testing.T) {
	const tenant = "6f1c2a8e-0000-4000-8000-000000000001"
	cases := []struct {
		name, expected string
		claims         jwt.MapClaims
		ok             bool
	}{
		{"match", tenant, accessClaims(), true},
		{"mismatch", tenant, with(accessClaims(), "tenant_id", "6f1c2a8e-0000-4000-8000-000000000002"), false},
		{"missing claim", tenant, with(accessClaims(), "tenant_id", nil), false},
		{"legacy tenant claim only", tenant, with(accessClaims(), "tenant_id", nil, "tenant", tenant), false},
		{"unset", "", with(accessClaims(), "tenant_id", "6f1c2a8e-0000-4000-8000-000000000002"), true},
		{"unset, missing claim", "", with(accessClaims(), "tenant_id", nil), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := newTestVerifier(t)
			v.ExpectedTenant = tc.expected
			if _, err := v.Verify(mint(t, jwt.SigningMethodRS256, tc.claims)); (err == nil) != tc.ok {
				t.Fatalf("Verify err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// ECO-012: a verifier built before auth is up recovers within jwksMinRefetch.
func TestVerifierRecoversWhenAuthComesUpAfterBoot(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	v, err := NewVerifier(context.Background(), jwksServer(t, &down), testIssuer, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	if v.Ready() {
		t.Fatal("Ready() = true with no keys")
	}
	down.Store(false)
	v.jwks.mu.Lock()
	v.jwks.attempted = time.Now().Add(-jwksMinRefetch) // the throttle window has passed
	v.jwks.mu.Unlock()
	if _, err := v.Verify(mint(t, jwt.SigningMethodRS256, accessClaims())); err != nil {
		t.Fatalf("Verify after auth came up: %v", err)
	}
	if !v.Ready() {
		t.Error("Ready() = false after keys loaded")
	}
}

// ECO-012: a readiness probe on Ready() must not wait for traffic. A replica that is
// not ready gets no tokens, so if only Verify loaded keys it would stay unready forever.
func TestReadyLoadsKeysWhenAuthComesUpAfterBoot(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	v, err := NewVerifier(context.Background(), jwksServer(t, &down), testIssuer, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	down.Store(false)
	v.jwks.mu.Lock()
	v.jwks.attempted = time.Now().Add(-jwksMinRefetch)
	v.jwks.mu.Unlock()
	if !v.Ready() {
		t.Fatal("Ready() = false after auth came up, with no token verified")
	}
}

// dpopProof signs an RFC 9449 proof with key for method+url, bound to token.
func dpopProof(t *testing.T, key *ecdsa.PrivateKey, method, url, token string) string {
	t.Helper()
	ath := sha256.Sum256([]byte(token))
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"jti": rand.Text(), "htm": method, "htu": url, "iat": time.Now().Unix(), "ath": b64(ath[:]),
	})
	tok.Header["typ"] = "dpop+jwt"
	tok.Header["jwk"] = map[string]string{"kty": "EC", "crv": "P-256", "x": b64(key.X.FillBytes(make([]byte, 32))), "y": b64(key.Y.FillBytes(make([]byte, 32)))}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func jkt(key *ecdsa.PrivateKey) string {
	return jwk{Kty: "EC", Crv: "P-256", X: b64(key.X.FillBytes(make([]byte, 32))), Y: b64(key.Y.FillBytes(make([]byte, 32)))}.thumbprint()
}

// ECO-033 + ECO-034: scheme handling, DPoP binding and RFC 6750 error shape.
func TestMiddleware(t *testing.T) {
	v := newTestVerifier(t)
	client, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	plain := mint(t, jwt.SigningMethodRS256, accessClaims())
	bound := mint(t, jwt.SigningMethodRS256, with(accessClaims(), "token_type", "DPoP", "cnf", map[string]any{"jkt": jkt(client)}))
	const url = "http://api.example/orders"

	h := v.Middleware(RequirePermission("orders:write", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})))
	cases := []struct {
		name, authz, proof string
		status             int
		wwwAuth            string
	}{
		{"no credential", "", "", 401, "Bearer"},
		{"plain Bearer", "Bearer " + plain, "", 200, ""},
		{"garbage", "Bearer x.y.z", "", 401, `Bearer error="invalid_token"`},
		{"bound token as Bearer", "Bearer " + bound, "", 401, `Bearer error="invalid_token"`},
		{"bound token, DPoP, good proof", "DPoP " + bound, dpopProof(t, client, "GET", url, bound), 200, ""},
		{"bound token, DPoP, proof for another key", "DPoP " + bound, dpopProof(t, other, "GET", url, bound), 401, `Bearer error="invalid_token"`},
		{"bound token, DPoP, proof for another URL", "DPoP " + bound, dpopProof(t, client, "GET", "http://api.example/admin", bound), 401, `Bearer error="invalid_token"`},
		{"bound token, DPoP, no proof", "DPoP " + bound, "", 401, `Bearer error="invalid_token"`},
		{"missing permission", "Bearer " + mint(t, jwt.SigningMethodRS256, with(accessClaims(), "permissions", nil)), "", 403, `Bearer error="insufficient_scope", scope="orders:write"`},
		{"permission only in scope (ECO-019)", "Bearer " + mint(t, jwt.SigningMethodRS256, with(accessClaims(), "permissions", nil, "scope", "openid orders:write")), "", 403, `Bearer error="insufficient_scope", scope="orders:write"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", url+"?page=2", nil)
			if tc.authz != "" {
				r.Header.Set("Authorization", tc.authz)
			}
			if tc.proof != "" {
				r.Header.Set("DPoP", tc.proof)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, tc.status, w.Body)
			}
			if got := w.Header().Get("WWW-Authenticate"); got != tc.wwwAuth {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tc.wwwAuth)
			}
			if tc.status != 200 && !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
				t.Errorf("Content-Type = %q, want application/json", w.Header().Get("Content-Type"))
			}
		})
	}

	t.Run("replayed proof", func(t *testing.T) {
		proof := dpopProof(t, client, "GET", url, bound)
		for i, want := range []int{200, 401} {
			r := httptest.NewRequest("GET", url, nil)
			r.Header.Set("Authorization", "DPoP "+bound)
			r.Header.Set("DPoP", proof)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("use %d: status = %d, want %d", i+1, w.Code, want)
			}
		}
	})
}

type mapReplayCache struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (m *mapReplayCache) Store(_ context.Context, id string, _ time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen[id] {
		return false, nil
	}
	m.seen[id] = true
	return true, nil
}

// ECO-033: replicas sharing a ReplayCache refuse a proof another replica accepted.
func TestSharedReplayCache(t *testing.T) {
	shared := &mapReplayCache{seen: map[string]bool{}}
	a, b := newTestVerifier(t), newTestVerifier(t)
	a.ReplayCache, b.ReplayCache = shared, shared
	client, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bound := mint(t, jwt.SigningMethodRS256, with(accessClaims(), "token_type", "DPoP", "cnf", map[string]any{"jkt": jkt(client)}))
	const url = "http://api.example/orders"
	proof := dpopProof(t, client, "GET", url, bound)
	for i, v := range []*Verifier{a, b} {
		r := httptest.NewRequest("GET", url, nil)
		r.Header.Set("Authorization", "DPoP "+bound)
		r.Header.Set("DPoP", proof)
		_, err := v.VerifyRequest(r)
		if (err == nil) != (i == 0) {
			t.Fatalf("replica %d: err = %v", i, err)
		}
	}
}

// TST-021 case 5: forgeries and stale tokens are refused.
func TestVerifyRefusesForgedAndStaleTokens(t *testing.T) {
	v := newTestVerifier(t)
	good := mint(t, jwt.SigningMethodRS256, accessClaims())
	parts := strings.Split(good, ".")
	h, p, s := parts[0], parts[1], parts[2]
	forged := b64([]byte(`{"sub":"admin","aud":"` + testAudience + `","iss":"` + testIssuer + `","exp":4102444800,"token_type":"access_token"}`))

	// HS256 keyed with the RSA public key: the classic algorithm confusion.
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims())
	hs.Header["kid"], hs.Header["typ"] = "k1", "at+jwt"
	pubDER, err := x509.MarshalPKIXPublicKey(&testKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	hsToken, err := hs.SignedString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	if err != nil {
		t.Fatal(err)
	}
	none := b64([]byte(`{"alg":"none","typ":"at+jwt","kid":"k1"}`)) + "." + p + "."

	for name, token := range map[string]string{
		"payload swapped under a valid signature": h + "." + forged + "." + s,
		"signature of another token":              h + "." + p + "." + strings.SplitN(mint(t, jwt.SigningMethodRS256, with(accessClaims(), "sub", "other")), ".", 3)[2],
		"alg none":                                none,
		"HS256 keyed with the public key":         hsToken,
		"expired beyond the leeway":               mint(t, jwt.SigningMethodRS256, with(accessClaims(), "exp", time.Now().Add(-2*time.Minute).Unix())),
		"not a JWT":                               "abc",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(token); err == nil {
				t.Fatal("Verify accepted it")
			}
		})
	}
}

// TST-021 case 5: an unknown kid refetches the JWKS (a rotation) and is refused when
// the key is still not published; a JWKS that cannot be fetched verifies nothing.
func TestVerifyUnknownKidAndJWKSFailure(t *testing.T) {
	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwkOf := func(kid string, k *rsa.PrivateKey) string {
		return `{"kty":"RSA","use":"sig","kid":"` + kid + `","n":"` + b64(k.N.Bytes()) + `","e":"` + b64(big.NewInt(int64(k.E)).Bytes()) + `"}`
	}
	var published atomic.Bool // k2 published yet
	var fetches, status atomic.Int32
	status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		w.WriteHeader(int(status.Load()))
		keys := jwkOf("k1", testKey)
		if published.Load() {
			keys += "," + jwkOf("k2", rotated)
		}
		_, _ = w.Write([]byte(`{"keys":[` + keys + `]}`))
	}))
	t.Cleanup(srv.Close)
	v, err := NewVerifier(context.Background(), srv.URL, testIssuer, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	k2 := jwt.NewWithClaims(jwt.SigningMethodRS256, accessClaims())
	k2.Header["kid"], k2.Header["typ"] = "k2", "at+jwt"
	token, err := k2.SignedString(rotated)
	if err != nil {
		t.Fatal(err)
	}
	pastThrottle := func() {
		v.jwks.mu.Lock()
		v.jwks.attempted = time.Now().Add(-jwksMinRefetch)
		v.jwks.mu.Unlock()
	}

	pastThrottle()
	before := fetches.Load()
	if _, err := v.Verify(token); err == nil {
		t.Fatal("accepted a kid the JWKS does not publish")
	}
	if fetches.Load() != before+1 {
		t.Fatalf("unknown kid fetched the JWKS %d times, want 1", fetches.Load()-before)
	}
	if _, err := v.Verify(token); err == nil || fetches.Load() != before+1 {
		t.Fatalf("second unknown kid inside the throttle: err=%v fetches=%d, want refused without a fetch", err, fetches.Load()-before)
	}

	published.Store(true)
	pastThrottle()
	if _, err := v.Verify(token); err != nil {
		t.Fatalf("Verify after the rotated key was published: %v", err)
	}

	status.Store(http.StatusServiceUnavailable)
	down, err := NewVerifier(context.Background(), srv.URL, testIssuer, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := down.Verify(mint(t, jwt.SigningMethodRS256, accessClaims())); err == nil {
		t.Fatal("verified with no JWKS")
	}
}
