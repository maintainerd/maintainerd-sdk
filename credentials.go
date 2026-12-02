package sdk

import (
	"context"
	"fmt"
)

// Credentials supplies the caller's identity token for every request — the
// maintainerd analog of AWS SigV4 signing. Under the maintainerd ecosystem the
// token is a system-Auth (IAM) token; standalone, it may be a service token or
// an end-user token. Implementations must be safe for concurrent use.
type Credentials interface {
	// Token returns the bearer token to attach, or "" for an anonymous call.
	Token(ctx context.Context) (string, error)
}

// StaticToken is a fixed bearer token (e.g. a service account token injected via
// the secret provider). Good enough for service-to-service calls.
type StaticToken string

func (t StaticToken) Token(context.Context) (string, error) { return string(t), nil }

// Anonymous attaches no credentials — for endpoints that do not require auth
// (health, setup-mode bootstrap) or for standalone services with auth disabled.
type Anonymous struct{}

func (Anonymous) Token(context.Context) (string, error) { return "", nil }

// perRPCCredentials attaches the credential token as gRPC "authorization" metadata
// on every call. A minting error fails the RPC with that error instead of silently
// sending an anonymous request.
type perRPCCredentials struct {
	creds      Credentials
	requireTLS bool
}

func (p perRPCCredentials) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	tok, err := p.creds.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("sdk: credentials: %w", err)
	}
	if tok == "" {
		return nil, nil
	}
	return map[string]string{"authorization": "Bearer " + tok}, nil
}

func (p perRPCCredentials) RequireTransportSecurity() bool { return p.requireTLS }
