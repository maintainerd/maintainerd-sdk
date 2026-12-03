package sdk

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ECO-004: auth refuses a client assertion without the client_id form field
// ("invalid_client: client_id is required"), so PrivateKeyJWT must send it.
func TestPrivateKeyJWTSendsClientID(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if got := r.PostForm.Get("client_id"); got != "svc-client" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"client_id is required"}`))
			return
		}
		if r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			t.Errorf("client_assertion_type = %q", r.PostForm.Get("client_assertion_type"))
		}
		claims := jwt.MapClaims{}
		if _, err := jwt.ParseWithClaims(r.PostForm.Get("client_assertion"), claims, func(*jwt.Token) (any, error) { return &key.PublicKey, nil }); err != nil {
			t.Errorf("assertion: %v", err)
		}
		if claims["iss"] != "svc-client" || claims["sub"] != "svc-client" || claims["aud"] != srvURL {
			t.Errorf("assertion iss/sub/aud = %v/%v/%v", claims["iss"], claims["sub"], claims["aud"])
		}
		_, _ = w.Write([]byte(`{"access_token":"at","expires_in":300}`))
	}))
	defer srv.Close()
	srvURL = srv.URL

	creds, err := PrivateKeyJWT(PrivateKeyJWTConfig{TokenEndpoint: srv.URL, ClientID: "svc-client", PrivateKeyPEM: pemKey})
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := creds.Token(context.Background()); err != nil || tok != "at" {
		t.Fatalf("Token() = %q, %v", tok, err)
	}
}

// ECO-031: a caller that needs one token to outlive a long batch widens the skew.
// A 300s token with a 299s skew is stale after 1s, so a second Token() re-mints.
func TestRefreshSkewIsConfigurable(t *testing.T) {
	mints := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mints++
		_, _ = w.Write([]byte(`{"access_token":"at","expires_in":300}`))
	}))
	defer srv.Close()

	creds, err := ClientCredentials(ClientCredentialsConfig{TokenEndpoint: srv.URL, ClientID: "c", ClientSecret: "s", RefreshSkew: 299 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	src := creds.(*cachedTokenSource)
	if _, err := src.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := time.Until(src.exp); d > 2*time.Second {
		t.Fatalf("cached for %v, want about 1s (300s token, 299s skew)", d)
	}
}

// ECO-031: an edge 502 with an HTML body must say so, not "decode token response".
func TestTokenErrorNamesStatusForNonJSONBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html>bad gateway</html>"))
	}))
	defer srv.Close()

	creds, _ := ClientCredentials(ClientCredentialsConfig{TokenEndpoint: srv.URL, ClientID: "c", ClientSecret: "s"})
	_, err := creds.Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "status 502") {
		t.Fatalf("err = %v, want it to name status 502", err)
	}
	if strings.Contains(err.Error(), "html") {
		t.Fatalf("err quotes the response body: %v", err)
	}
}
