package sdk_test

import (
	"context"
	"os"
	"testing"
	"time"

	sdk "github.com/maintainerd/sdk"
	"github.com/maintainerd/sdk/auth"
)

// TestContractAgainstLiveAuth runs the SDK against a real maintainerd-auth
// (ECO-027). It skips unless MAINTAINERD_CONTRACT_ISSUER is set. Setup needs an m2m
// client linked to an API; see README "Contract test".
//
//	MAINTAINERD_CONTRACT_ISSUER         auth's APP_PUBLIC_HOSTNAME
//	MAINTAINERD_CONTRACT_CLIENT_ID      m2m client (client_secret_basic/post)
//	MAINTAINERD_CONTRACT_CLIENT_SECRET
//	MAINTAINERD_CONTRACT_AUDIENCE       API identifier the client is linked to
//	MAINTAINERD_CONTRACT_TENANT_ID      the client's tenant UUID
//	MAINTAINERD_CONTRACT_PKJWT_CLIENT_ID, MAINTAINERD_CONTRACT_PKJWT_KEY_FILE
//	                                    optional private_key_jwt client and its PEM
func TestContractAgainstLiveAuth(t *testing.T) {
	issuer := os.Getenv("MAINTAINERD_CONTRACT_ISSUER")
	if issuer == "" {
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
		pk, err := sdk.PrivateKeyJWT(sdk.PrivateKeyJWTConfig{TokenEndpoint: p.TokenEndpoint, ClientID: pkID, PrivateKeyPEM: pem, Audience: audience})
		if err != nil {
			t.Fatal(err)
		}
		tok, err := pk.Token(ctx)
		if err != nil {
			t.Fatalf("private_key_jwt mint: %v", err)
		}
		if _, err := v.Verify(tok); err != nil {
			t.Fatalf("Verify private_key_jwt token: %v", err)
		}
	})
}
