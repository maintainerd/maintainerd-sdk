package sdk_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	authv1 "github.com/maintainerd/maintainerd-auth/api/gen/maintainerd/auth/v1"
	"google.golang.org/grpc"

	sdk "github.com/maintainerd/sdk"
	"github.com/maintainerd/sdk/auth"
	"github.com/maintainerd/sdk/authz"
)

// The README's Go blocks marked <!-- snippet: <name> --> (ECO-026), each held verbatim
// between "// snippet: <name>" and "// end snippet" in a function that supplies the
// names a reader would have in scope. TestReadmeSnippetsMatch keeps the two
// identical; TestReadmeSnippetsAgainstLiveAuth runs them against a real auth.

func readmeMiddleware(client *sdk.Client, mux *http.ServeMux, apiHandler http.Handler) {
	// snippet: readme/middleware
	// protect an HTTP surface with system-Auth
	mux.Handle("/api/", client.Auth.Middleware(apiHandler))
	// end snippet
}

func readmeAuthz(ctx context.Context, jwksURL, issuer, audience, appEnv string, mux *http.ServeMux, apiHandler http.Handler,
	r *http.Request, targetMRN string) (authz.Guard, error) {
	// snippet: readme/authz
	perms := authz.Map{
		Prefix: "/api/v1/",
		// Exact method + path wins over the segment pair. The "secrets" noun carries a
		// listing, a write, a reveal and a destroy — one pair could only be as strong as
		// the weakest of them.
		Exact: map[string]authz.Rule{
			"POST /api/v1/secrets/reveal":  {Permission: "secret:GetSecret"},
			"POST /api/v1/secrets":         {Permission: "secret:PutSecret"},
			"POST /api/v1/secrets/destroy": {Permission: "secret:DeleteSecret", Actor: authz.ActorUserOnly},
		},
		Routes: map[string]authz.Perms{
			// Reads are fine for a workload; creating a project is console work.
			"projects": {Read: "secret:ReadMetadata", Write: "secret:ManageProject",
				WriteActor: authz.ActorUserOnly},
		},
		Methods:              map[string]string{"/…/SecretService/Reveal": "secret:GetSecret"},
		MethodActors:         map[string]authz.Actor{"/…/SecretService/DestroySecret": authz.ActorUserOnly},
		OperationPermissions: []string{"secret:GetSecret", "secret:PutSecret"},
		BlanketActions:       []string{"secret:Admin"},
		ExemptPaths:          []string{"/healthz", "/api/v1/setup"},
	}

	guard, err := authz.Resolve(ctx, authz.Config{
		JWKSURL: jwksURL, Issuer: issuer, Audience: audience,
		Development: appEnv == "development",
		Service:     "secret",
		ServiceMRN:  "mrn:secret:maintainerd::service/secret-1",
	}, perms)
	guard.LogBanner()

	mux.Handle("/api/v1/", guard.Middleware(apiHandler))
	grpc.NewServer(
		grpc.UnaryInterceptor(guard.UnaryInterceptor()),
		grpc.StreamInterceptor(guard.StreamInterceptor()),
	)

	// in a handler — the check that matters
	p, _ := authz.FromContext(r.Context())
	if !p.Allows("secret:GetSecret", targetMRN) { /* 403 */
	}
	// end snippet
	return guard, err
}

func readmePDP(ctx context.Context, authAddr, tokenEndpoint, controlClientID string, controlKeyPEM []byte,
	mtls *tls.Config, tenantID, tenantMRN string) (bool, string, error) {
	// snippet: readme/pdp
	// core's control token: no Audience, auth's gRPC accepts only aud == client_id
	control, err := sdk.PrivateKeyJWT(sdk.PrivateKeyJWTConfig{
		TokenEndpoint: tokenEndpoint,
		ClientID:      controlClientID, // EnsureControlClient's oauth_client_id
		PrivateKeyPEM: controlKeyPEM,
	})
	if err != nil {
		return false, "", err
	}
	client, err := sdk.New(ctx, sdk.Config{
		AuthAddr:        authAddr, // e.g. "auth.internal:50051"
		AuthCredentials: control,
		TLS:             mtls, // core's client certificate: auth requires mutual TLS
	})
	if err != nil {
		return false, "", err
	}
	defer client.Close()

	// the PDP: every error, ErrPDPUnavailable included, comes with a deny
	d, err := client.Authz.Authorize(ctx, "tenant:read", tenantMRN)
	if err != nil {
		return false, "", err
	}

	// a control-plane RPC
	t, err := client.Control.Tenants.GetTenant(ctx, &authv1.GetTenantRequest{TenantId: tenantID})
	if err != nil {
		return false, "", err
	}
	// end snippet
	return d.Allowed, t.GetTenant().GetName(), nil
}

var snippetMarker = regexp.MustCompile("(?s)<!-- snippet: (\\S+) -->\n```go\n(.*?)```")

// normalize compares blocks by their words: indentation, alignment and line
// breaks are gofmt's business, the code is not.
func normalize(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestReadmeSnippetsMatch(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	here, err := os.ReadFile("snippets_test.go")
	if err != nil {
		t.Fatal(err)
	}
	held := map[string][]string{}
	var name string
	var buf []string
	sc := bufio.NewScanner(strings.NewReader(string(here)))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(l, "// snippet: "):
			name, buf = strings.TrimPrefix(l, "// snippet: "), nil
		case l == "// end snippet":
			held[name], name = buf, ""
		case name != "":
			buf = append(buf, sc.Text())
		}
	}
	marked := snippetMarker.FindAllStringSubmatch(string(readme), -1)
	if len(marked) == 0 {
		t.Fatal("README marks no snippets")
	}
	for _, m := range marked {
		got, ok := held[m[1]]
		if !ok {
			t.Errorf("README snippet %s has no copy in snippets_test.go, so nothing runs it", m[1])
			continue
		}
		delete(held, m[1])
		if a, b := normalize(m[2]), normalize(strings.Join(got, "\n")); a != b {
			t.Errorf("README snippet %s differs from its copy in snippets_test.go:\nREADME:\n%s\n\ntest:\n%s", m[1], a, b)
		}
	}
	for n := range held {
		t.Errorf("snippets_test.go holds %s, which README no longer marks", n)
	}
}

func TestReadmeSnippetsAgainstLiveAuth(t *testing.T) {
	issuer := os.Getenv("MAINTAINERD_CONTRACT_ISSUER")
	if issuer == "" {
		t.Skip("MAINTAINERD_CONTRACT_ISSUER not set; no live auth to test against")
	}
	audience := os.Getenv("MAINTAINERD_CONTRACT_AUDIENCE")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p, err := auth.Discover(ctx, issuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := sdk.ClientCredentials(sdk.ClientCredentialsConfig{TokenEndpoint: p.TokenEndpoint,
		ClientID: os.Getenv("MAINTAINERD_CONTRACT_CLIENT_ID"), ClientSecret: os.Getenv("MAINTAINERD_CONTRACT_CLIENT_SECRET"), Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	token, err := creds.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	status := func(h http.Handler, path, bearer string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	t.Run("readme/middleware", func(t *testing.T) {
		client, err := sdk.New(ctx, sdk.Config{AuthJWKSURL: p.JWKSURI, AuthIssuer: issuer, AuthAudience: audience})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		mux := http.NewServeMux()
		readmeMiddleware(client, mux, ok)
		for _, c := range []struct {
			bearer string
			want   int
		}{{token, http.StatusNoContent}, {"", http.StatusUnauthorized}, {token + "x", http.StatusUnauthorized}} {
			if got := status(mux, "/api/orders", c.bearer); got != c.want {
				t.Errorf("bearer %.8q...: status %d, want %d", c.bearer, got, c.want)
			}
		}
	})

	t.Run("readme/authz", func(t *testing.T) {
		mux := http.NewServeMux()
		guard, err := readmeAuthz(ctx, p.JWKSURI, issuer, audience, "development", mux, ok,
			httptest.NewRequest(http.MethodGet, "/", nil), "mrn:secret:maintainerd::project/p1")
		if err != nil {
			t.Fatal(err)
		}
		if guard.Mode != authz.ModeEnforced {
			t.Fatalf("guard mode %v, want enforced", guard.Mode)
		}
		// The seeded client holds no permissions (auth lets no one grant a newly
		// created one), so a valid token is authenticated and then denied.
		for _, c := range []struct {
			path, bearer string
			want         int
		}{
			{"/api/v1/projects", token, http.StatusForbidden},
			{"/api/v1/projects", "", http.StatusUnauthorized},
			{"/api/v1/unmapped", token, http.StatusForbidden},
			{"/api/v1/setup", "", http.StatusNoContent},
		} {
			if got := status(mux, c.path, c.bearer); got != c.want {
				t.Errorf("GET %s (token %v): status %d, want %d", c.path, c.bearer != "", got, c.want)
			}
		}
	})
}
