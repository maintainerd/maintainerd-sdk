package sdk_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	sdk "github.com/maintainerd/sdk"
	"github.com/maintainerd/sdk/auth"
)

// TestContractAgainstLiveAuth runs the SDK against a real maintainerd-auth
// (ECO-027, TST-021 case 6). It skips unless MAINTAINERD_CONTRACT_ISSUER is set.
// contract/up.sh starts and seeds an auth and writes these variables; see README
// "Contract test".
//
//	MAINTAINERD_CONTRACT_ISSUER         auth's APP_PUBLIC_HOSTNAME
//	MAINTAINERD_CONTRACT_CLIENT_ID      m2m client (client_secret_basic/post)
//	MAINTAINERD_CONTRACT_CLIENT_SECRET
//	MAINTAINERD_CONTRACT_AUDIENCE       API identifier the client is linked to
//	MAINTAINERD_CONTRACT_TENANT_ID      the client's tenant UUID
//	MAINTAINERD_CONTRACT_PKJWT_CLIENT_ID, MAINTAINERD_CONTRACT_PKJWT_KEY_FILE
//	                                    optional private_key_jwt client and its PEM
//	MAINTAINERD_CONTRACT_PKJWT_KEY_ID   optional kid of its registered JWK
//	MAINTAINERD_CONTRACT_SPA_CLIENT_ID, MAINTAINERD_CONTRACT_SPA_REDIRECT_URI,
//	MAINTAINERD_CONTRACT_USERNAME, MAINTAINERD_CONTRACT_PASSWORD
//	                                    optional public client and user for the
//	                                    user-token cases (userinfo, ID token)
//
// With MAINTAINERD_CONTRACT_REQUIRED set (CI), a missing issuer fails instead of skipping.
func TestContractAgainstLiveAuth(t *testing.T) {
	issuer := os.Getenv("MAINTAINERD_CONTRACT_ISSUER")
	if issuer == "" {
		if os.Getenv("MAINTAINERD_CONTRACT_REQUIRED") != "" {
			t.Fatal("MAINTAINERD_CONTRACT_REQUIRED is set but MAINTAINERD_CONTRACT_ISSUER is not")
		}
		t.Skip("MAINTAINERD_CONTRACT_ISSUER not set; no live auth to test against")
	}
	env := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("%s is required with MAINTAINERD_CONTRACT_ISSUER", k)
		}
		return v
	}
	clientID, secret := env("MAINTAINERD_CONTRACT_CLIENT_ID"), env("MAINTAINERD_CONTRACT_CLIENT_SECRET")
	audience, tenant := env("MAINTAINERD_CONTRACT_AUDIENCE"), env("MAINTAINERD_CONTRACT_TENANT_ID")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	p, err := auth.Discover(ctx, issuer, nil)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if p.TokenEndpoint == "" || p.JWKSURI == "" || p.IntrospectionEndpoint == "" || p.RevocationEndpoint == "" {
		t.Fatalf("discovery is missing endpoints: %+v", p)
	}

	creds, err := sdk.ClientCredentials(sdk.ClientCredentialsConfig{TokenEndpoint: p.TokenEndpoint, ClientID: clientID, ClientSecret: secret, Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	token, err := creds.Token(ctx)
	if err != nil {
		t.Fatalf("client_credentials: %v", err)
	}

	v, err := auth.NewVerifier(ctx, p.JWKSURI, issuer, audience)
	if err != nil {
		t.Fatal(err)
	}
	v.ExpectedTenant = tenant
	c, err := v.Verify(token)
	if err != nil {
		t.Fatalf("Verify of a token auth just minted: %v", err)
	}
	if c.Tenant != tenant || c.Raw["client_id"] != clientID {
		t.Fatalf("claims tenant/client_id = %q/%v, want %q/%q", c.Tenant, c.Raw["client_id"], tenant, clientID)
	}

	t.Run("wrong audience refused", func(t *testing.T) {
		other, _ := auth.NewVerifier(ctx, p.JWKSURI, issuer, audience+"-other")
		if _, err := other.Verify(token); err == nil {
			t.Fatal("a verifier for another API accepted the token")
		}
	})
	t.Run("wrong issuer refused", func(t *testing.T) {
		other, _ := auth.NewVerifier(ctx, p.JWKSURI, issuer+"/other", audience)
		if _, err := other.Verify(token); err == nil {
			t.Fatal("a verifier for another issuer accepted the token")
		}
	})
	t.Run("wrong tenant refused", func(t *testing.T) {
		other, _ := auth.NewVerifier(ctx, p.JWKSURI, issuer, audience)
		other.ExpectedTenant = "00000000-0000-0000-0000-000000000000"
		if _, err := other.Verify(token); err == nil {
			t.Fatal("a verifier for another tenant accepted the token")
		}
	})

	t.Run("introspection and revocation", func(t *testing.T) {
		ic := auth.IntrospectionConfig{IntrospectionEndpoint: p.IntrospectionEndpoint, ClientID: clientID, ClientSecret: secret}
		in, err := auth.Introspect(ctx, token, ic)
		if err != nil {
			t.Fatalf("Introspect: %v", err)
		}
		if !in.Active || in.Tenant != tenant || in.ClientID != clientID {
			t.Fatalf("introspection active/tenant/client = %v/%q/%q", in.Active, in.Tenant, in.ClientID)
		}
		rc := auth.RevocationConfig{RevocationEndpoint: p.RevocationEndpoint, ClientID: clientID, ClientSecret: secret}
		if err := auth.Revoke(ctx, token, "access_token", rc); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if in, err = auth.Introspect(ctx, token, ic); err != nil || in.Active {
			t.Fatalf("after revoke: active=%v err=%v", in != nil && in.Active, err)
		}
	})

	t.Run("private_key_jwt", func(t *testing.T) {
		pkID, keyFile := os.Getenv("MAINTAINERD_CONTRACT_PKJWT_CLIENT_ID"), os.Getenv("MAINTAINERD_CONTRACT_PKJWT_KEY_FILE")
		if pkID == "" || keyFile == "" {
			t.Skip("MAINTAINERD_CONTRACT_PKJWT_CLIENT_ID / _KEY_FILE not set")
		}
		pem, err := os.ReadFile(keyFile)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := sdk.PrivateKeyJWT(sdk.PrivateKeyJWTConfig{TokenEndpoint: p.TokenEndpoint, ClientID: pkID, PrivateKeyPEM: pem,
			KeyID: os.Getenv("MAINTAINERD_CONTRACT_PKJWT_KEY_ID"), Audience: audience})
		if err != nil {
			t.Fatal(err)
		}
		tok, err := pk.Token(ctx)
		if err != nil {
			t.Fatalf("private_key_jwt mint: %v", err)
		}
		c, err := v.Verify(tok)
		if err != nil {
			t.Fatalf("Verify private_key_jwt token: %v", err)
		}
		if c.Raw["client_id"] != pkID {
			t.Fatalf("client_id = %v, want %q", c.Raw["client_id"], pkID)
		}
	})

	t.Run("user token: verify, userinfo, ID token refused", func(t *testing.T) {
		spa, redirect := os.Getenv("MAINTAINERD_CONTRACT_SPA_CLIENT_ID"), os.Getenv("MAINTAINERD_CONTRACT_SPA_REDIRECT_URI")
		user, pass := os.Getenv("MAINTAINERD_CONTRACT_USERNAME"), os.Getenv("MAINTAINERD_CONTRACT_PASSWORD")
		if spa == "" || redirect == "" || user == "" || pass == "" {
			t.Skip("MAINTAINERD_CONTRACT_SPA_* / _USERNAME / _PASSWORD not set")
		}
		at, idToken := codeFlow(t, ctx, issuer, p.TokenEndpoint, spa, redirect, audience, user, pass)
		c, err := v.Verify(at)
		if err != nil {
			t.Fatalf("Verify a user's access token: %v", err)
		}
		if c.Subject == "" || c.Raw["client_id"] != spa {
			t.Fatalf("user token sub/client_id = %q/%v", c.Subject, c.Raw["client_id"])
		}
		info, err := auth.UserInfo(ctx, p.UserinfoEndpoint, at, nil)
		if err != nil {
			t.Fatalf("UserInfo: %v", err)
		}
		if info["sub"] != c.Subject {
			t.Fatalf("userinfo sub = %v, want the token's %q", info["sub"], c.Subject)
		}
		// Same key, issuer and (for a verifier of the client) audience: only the type tells them apart.
		asClient, _ := auth.NewVerifier(ctx, p.JWKSURI, issuer, spa)
		if _, err := asClient.Verify(idToken); err == nil {
			t.Fatal("an ID token passed as an access token")
		}
	})
}

// codeFlow signs the user in on the hosted login (cookie session) and plays the
// authorization code + PKCE flow over HTTP, as auth's own e2e tier does
// (tests/e2e/rp_oidc_test.go). It returns the access and ID tokens.
func codeFlow(t *testing.T, ctx context.Context, issuer, tokenEndpoint, clientID, redirect, audience, user, pass string) (string, string) {
	t.Helper()
	post := func(u string, body any, hdr map[string]string) *http.Response {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	login := post(issuer+"/api/v1/login?client_id="+url.QueryEscape(clientID), map[string]string{"username": user, "password": pass},
		map[string]string{"X-Token-Delivery": "cookie"})
	_ = login.Body.Close()
	if login.StatusCode != http.StatusOK {
		t.Fatalf("hosted login: %d", login.StatusCode)
	}

	verifier := rand.Text() + rand.Text()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect}, "scope": {"openid profile email"},
		"state": {"st"}, "nonce": {"n"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "audience": {audience}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/api/v1/oauth/authorize?"+q.Encode(), nil)
	for _, c := range login.Cookies() {
		req.AddCookie(c)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var authz struct {
		Data struct {
			RedirectURI string `json:"redirect_uri"`
		} `json:"data"`
	}
	err = json.NewDecoder(res.Body).Decode(&authz)
	_ = res.Body.Close()
	back, perr := url.Parse(authz.Data.RedirectURI)
	if err != nil || perr != nil || back.Query().Get("code") == "" || back.Query().Get("state") != "st" {
		t.Fatalf("authorize: status %d, redirect %q, err %v", res.StatusCode, authz.Data.RedirectURI, err)
	}

	form := url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "redirect_uri": {redirect},
		"client_id": {clientID}, "code_verifier": {verifier}}
	res, err = http.PostForm(tokenEndpoint, form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&tok); err != nil || res.StatusCode != http.StatusOK || tok.AccessToken == "" || tok.IDToken == "" {
		t.Fatalf("code exchange: status %d, err %v", res.StatusCode, err)
	}
	return tok.AccessToken, tok.IDToken
}
