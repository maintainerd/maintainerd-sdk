package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ECO-025: OIDC Discovery §4.3 issuer check and a targeted error for the login app.
func TestDiscover(t *testing.T) {
	var issuer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html>"))
			return
		}
		_, _ = w.Write([]byte(`{"issuer":"` + issuer + `","jwks_uri":"` + issuer + `/.well-known/jwks.json"}`))
	}))
	defer srv.Close()

	issuer = srv.URL
	if p, err := Discover(context.Background(), srv.URL+"/", nil); err != nil || p.Issuer != srv.URL {
		t.Fatalf("Discover(own issuer) = %v, %v", p, err)
	}

	issuer = "https://identity-api.auth.maintainerd.local"
	_, err := Discover(context.Background(), srv.URL, nil)
	if err == nil || !strings.Contains(err.Error(), "issuer mismatch") || !strings.Contains(err.Error(), issuer) {
		t.Fatalf("Discover(other issuer) err = %v, want an issuer mismatch naming %s", err, issuer)
	}

	_, err = Discover(context.Background(), srv.URL+"/login-app", nil)
	if err == nil || !strings.Contains(err.Error(), "hosted login app") {
		t.Fatalf("Discover(HTML) err = %v, want the login-app hint", err)
	}
}
