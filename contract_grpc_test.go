package sdk_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"

	authv1 "github.com/maintainerd/maintainerd-auth/api/gen/maintainerd/auth/v1"

	sdk "github.com/maintainerd/sdk"
	"github.com/maintainerd/sdk/auth"
	"github.com/maintainerd/sdk/authz"
)

// TestContractPDPAndControlPlane runs the PDP, policy bundle and control-plane
// clients against the live auth's gRPC listener (ECO-041), as core calls it:
// mutual TLS and a private_key_jwt control token minted with no audience. It
// skips unless MAINTAINERD_CONTRACT_GRPC_ADDR is set; contract/up.sh writes:
//
//	MAINTAINERD_CONTRACT_GRPC_ADDR        auth's gRPC listener (CONTROL_PLANE_ENABLED)
//	MAINTAINERD_CONTRACT_GRPC_CA_FILE     the CA of its server and client certificates
//	MAINTAINERD_CONTRACT_GRPC_CERT_FILE, MAINTAINERD_CONTRACT_GRPC_KEY_FILE
//	                                      the client certificate core presents
//	MAINTAINERD_CONTRACT_CONTROL_CLIENT_ID, MAINTAINERD_CONTRACT_CONTROL_KEY_FILE,
//	MAINTAINERD_CONTRACT_CONTROL_KEY_ID   the control client EnsureControlClient made
//	                                      for service "core", whose policy allows tenant:read only
//	MAINTAINERD_CONTRACT_TENANT_ID, MAINTAINERD_CONTRACT_TENANT_NAME
//	                                      the system tenant
//
// With MAINTAINERD_CONTRACT_REQUIRED set (CI), a missing address fails instead of skipping.
func TestContractPDPAndControlPlane(t *testing.T) {
	addr := os.Getenv("MAINTAINERD_CONTRACT_GRPC_ADDR")
	if addr == "" {
		if os.Getenv("MAINTAINERD_CONTRACT_REQUIRED") != "" {
			t.Fatal("MAINTAINERD_CONTRACT_REQUIRED is set but MAINTAINERD_CONTRACT_GRPC_ADDR is not")
		}
		t.Skip("MAINTAINERD_CONTRACT_GRPC_ADDR not set; no live auth gRPC to test against")
	}
	env := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("%s is required with MAINTAINERD_CONTRACT_GRPC_ADDR", k)
		}
		return v
	}
	read := func(k string) []byte {
		b, err := os.ReadFile(env(k))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tenantID, tenantName := env("MAINTAINERD_CONTRACT_TENANT_ID"), env("MAINTAINERD_CONTRACT_TENANT_NAME")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	p, err := auth.Discover(ctx, env("MAINTAINERD_CONTRACT_ISSUER"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// No Audience: auth's gRPC accepts only a token whose aud is the client_id.
	control, err := sdk.PrivateKeyJWT(sdk.PrivateKeyJWTConfig{
		TokenEndpoint: p.TokenEndpoint,
		ClientID:      env("MAINTAINERD_CONTRACT_CONTROL_CLIENT_ID"),
		PrivateKeyPEM: read("MAINTAINERD_CONTRACT_CONTROL_KEY_FILE"),
		KeyID:         env("MAINTAINERD_CONTRACT_CONTROL_KEY_ID"),
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(read("MAINTAINERD_CONTRACT_GRPC_CERT_FILE"), read("MAINTAINERD_CONTRACT_GRPC_KEY_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read("MAINTAINERD_CONTRACT_GRPC_CA_FILE")) {
		t.Fatal("no CA certificate in MAINTAINERD_CONTRACT_GRPC_CA_FILE")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{cert}}

	client, err := sdk.New(ctx, sdk.Config{AuthAddr: addr, AuthCredentials: control, TLS: tlsCfg})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	tenantMRN := "mrn:auth:" + tenantName + "::tenant/" + tenantID

	t.Run("PDP allows the policy's action", func(t *testing.T) {
		d, err := client.Authz.Authorize(ctx, "tenant:read", tenantMRN)
		if err != nil {
			t.Fatal(err)
		}
		if !d.Allowed || d.PolicyVersion == "" {
			t.Fatalf("decision = %+v, want an allow with a policy version", d)
		}
	})

	t.Run("PDP denies anything else", func(t *testing.T) {
		d, err := client.Authz.Authorize(ctx, "tenant:delete", tenantMRN)
		if err != nil {
			t.Fatal(err)
		}
		if d.Allowed {
			t.Fatalf("decision = %+v, want a deny", d)
		}
	})

	t.Run("policy bundle with ETag", func(t *testing.T) {
		src := authz.NewBundleSource(client.Control.Services, authz.BundleSourceConfig{})
		if err := src.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		b, etag, err := src.Bundle()
		if err != nil {
			t.Fatal(err)
		}
		if b.GetService() != "core" || etag == "" || len(b.GetPolicies()) == 0 {
			t.Fatalf("bundle = %v, etag %q", b, etag)
		}
		// The conditional refresh answers not_modified and keeps the same bundle.
		resp, err := client.Control.Services.GetMyPolicyBundle(ctx, &authv1.GetMyPolicyBundleRequest{IfNoneMatch: etag})
		if err != nil || !resp.GetNotModified() {
			t.Fatalf("conditional GetMyPolicyBundle = %v, %v; want not_modified", resp, err)
		}
		if err := src.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if again, etag2, err := src.Bundle(); err != nil || again != b || etag2 != etag {
			t.Fatalf("after refresh: %v %q %v", again, etag2, err)
		}
	})

	t.Run("control plane reads the tenant", func(t *testing.T) {
		resp, err := client.Control.Tenants.GetTenant(ctx, &authv1.GetTenantRequest{TenantId: tenantID})
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetTenant().GetName() != tenantName {
			t.Fatalf("tenant = %v, want %q", resp.GetTenant(), tenantName)
		}
	})

	t.Run("readme/pdp", func(t *testing.T) {
		allowed, name, err := readmePDP(ctx, addr, p.TokenEndpoint, env("MAINTAINERD_CONTRACT_CONTROL_CLIENT_ID"),
			read("MAINTAINERD_CONTRACT_CONTROL_KEY_FILE"), tlsCfg, tenantID, tenantMRN)
		if err != nil || !allowed || name != tenantName {
			t.Fatalf("readme/pdp = %v, %q, %v", allowed, name, err)
		}
	})

	t.Run("an unreachable PDP is a deny", func(t *testing.T) {
		down, err := sdk.New(ctx, sdk.Config{AuthAddr: "127.0.0.1:1", AuthCredentials: control, TLS: tlsCfg})
		if err != nil {
			t.Fatal(err)
		}
		defer down.Close()
		d, err := down.Authz.Authorize(ctx, "tenant:read", tenantMRN)
		if d.Allowed || !errors.Is(err, authz.ErrPDPUnavailable) {
			t.Fatalf("decision = %+v, err = %v; want a deny with ErrPDPUnavailable", d, err)
		}
	})
}
