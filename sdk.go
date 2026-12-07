// Package sdk is the maintainerd client SDK — the one library external apps and
// maintainerd services import to CALL maintainerd's PRODUCT services (the
// aws-sdk-go analog). It wires typed service clients (secret, and future
// services like storage), attaches identity (Credentials — the SigV4 analog),
// and provides system-Auth (IAM) token verification.
//
// It deliberately does NOT expose core's own control plane (core's AgentGateway,
// the docker runtime, orchestration). Those are internal wiring, not services an
// app consumes — exactly the AWS line where aws-sdk-go ships S3/DynamoDB
// clients but not AWS's internal control plane. Auth's gRPC surface is a
// product service: with AuthAddr set, Authz asks its PDP and Control drives the
// provisioning RPCs core makes (ECO-041).
//
//	client, _ := sdk.New(ctx, sdk.Config{
//	    SecretAddr:   "secret.example:9092", // TLS with system roots by default
//	    AuthJWKSURL:  "https://identity-api.auth.local/.well-known/jwks.json",
//	    AuthIssuer:   "https://identity-api.auth.local",
//	    AuthAudience: "orders-api",
//	    Credentials:  sdk.StaticToken(serviceToken),
//	})
//	val, _ := client.Secret.Get(ctx, "db/password")
package sdk

import (
	"context"
	"crypto/tls"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/maintainerd/sdk/auth"
	"github.com/maintainerd/sdk/authz"
	"github.com/maintainerd/sdk/control"
	"github.com/maintainerd/sdk/secret"
)

// Config configures the SDK client. Only the services whose addresses are set
// are dialed; the rest stay nil.
type Config struct {
	SecretAddr   string // maintainerd-secret SecretService (e.g. "localhost:9092")
	AuthAddr     string // maintainerd-auth gRPC: PDP and control plane (e.g. "auth.internal:50051")
	AuthJWKSURL  string // system-Auth JWKS URL for token verification
	AuthIssuer   string // required with AuthJWKSURL: auth's issuer (APP_PUBLIC_HOSTNAME)
	AuthAudience string // required with AuthJWKSURL: this API's audience

	// Credentials attaches the caller's identity token to every request.
	// Defaults to Anonymous.
	Credentials Credentials
	// AuthCredentials replaces Credentials on the AuthAddr connection. Auth's gRPC
	// accepts only a token minted with no audience (aud == client_id), which is not
	// the token another service accepts. Defaults to Credentials.
	AuthCredentials Credentials

	// TLS configures the transport (mTLS client certs, a private CA). Nil means TLS
	// with the system roots: bearer tokens must never cross the wire in clear text.
	TLS *tls.Config
	// Insecure dials in plaintext and lets Credentials send tokens over it. Local
	// development only; it must be set explicitly.
	Insecure bool

	// DialOptions are appended to the defaults.
	DialOptions []grpc.DialOption
}

// Client is the aggregate SDK entrypoint. Sub-clients are nil unless their
// address (or the JWKS URL, for Auth) was configured.
type Client struct {
	Secret  *secret.Client
	Auth    *auth.Verifier
	Authz   *authz.PDP      // with AuthAddr: auth's PDP
	Control *control.Client // with AuthAddr: auth's control-plane services

	conns []*grpc.ClientConn
}

// New builds the client, dialing each configured product service and (if
// AuthJWKSURL is set) initializing the token verifier.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Credentials == nil {
		cfg.Credentials = Anonymous{}
	}
	if cfg.AuthCredentials == nil {
		cfg.AuthCredentials = cfg.Credentials
	}
	transport := credentials.NewTLS(cfg.TLS)
	if cfg.Insecure {
		transport = insecure.NewCredentials()
	}
	dialOpts := func(creds Credentials) []grpc.DialOption {
		return append([]grpc.DialOption{
			grpc.WithTransportCredentials(transport),
			// PerRPCCredentials (not an interceptor) so gRPC itself refuses to send the
			// token over a plaintext channel unless Insecure was chosen.
			grpc.WithPerRPCCredentials(perRPCCredentials{creds: creds, requireTLS: !cfg.Insecure}),
		}, cfg.DialOptions...)
	}

	cl := &Client{}
	if cfg.SecretAddr != "" {
		conn, err := grpc.NewClient(cfg.SecretAddr, dialOpts(cfg.Credentials)...)
		if err != nil {
			_ = cl.Close()
			return nil, err
		}
		cl.conns = append(cl.conns, conn)
		cl.Secret = secret.New(conn)
	}
	if cfg.AuthAddr != "" {
		conn, err := grpc.NewClient(cfg.AuthAddr, dialOpts(cfg.AuthCredentials)...)
		if err != nil {
			_ = cl.Close()
			return nil, err
		}
		cl.conns = append(cl.conns, conn)
		cl.Authz = authz.NewPDP(conn)
		cl.Control = control.New(conn)
	}
	if cfg.AuthJWKSURL != "" {
		v, err := auth.NewVerifier(ctx, cfg.AuthJWKSURL, cfg.AuthIssuer, cfg.AuthAudience)
		if err != nil {
			_ = cl.Close()
			return nil, err
		}
		cl.Auth = v
	}
	return cl, nil
}

// Close releases all dialed connections.
func (c *Client) Close() error {
	for _, conn := range c.conns {
		_ = conn.Close()
	}
	return nil
}
