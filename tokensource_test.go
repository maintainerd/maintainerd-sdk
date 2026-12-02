package sdk

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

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
