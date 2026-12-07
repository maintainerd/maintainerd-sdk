package sdk

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	authv1 "github.com/maintainerd/maintainerd-auth/api/gen/maintainerd/auth/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
)

type failingCreds struct{}

func (failingCreds) Token(context.Context) (string, error) {
	return "", errors.New("token endpoint rejected: invalid_client")
}

// plaintextServer runs a health service and counts the calls that reached it.
func plaintextServer(t *testing.T) (string, *atomic.Int32, *atomic.Value) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	var authz atomic.Value
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		calls.Add(1)
		md, _ := metadata.FromIncomingContext(ctx)
		authz.Store(strings.Join(md.Get("authorization"), ","))
		return h(ctx, req)
	}))
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String(), &calls, &authz
}

func check(ctx context.Context, conn *grpc.ClientConn) error {
	_, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	return err
}

// ECO-024: a failing credential fails the call; nothing is sent anonymously.
func TestCredentialErrorFailsTheCall(t *testing.T) {
	addr, calls, _ := plaintextServer(t)
	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithPerRPCCredentials(perRPCCredentials{creds: failingCreds{}}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	err = check(context.Background(), conn)
	if err == nil || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("err = %v, want the credential error", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("%d anonymous call(s) reached the server", calls.Load())
	}
}

// ECO-024: a bearer is never sent over plaintext unless Insecure is set.
func TestNewRefusesPlaintextBearerUnlessInsecure(t *testing.T) {
	addr, _, authz := plaintextServer(t)
	plaintext := grpc.WithTransportCredentials(insecure.NewCredentials())
	if _, err := New(context.Background(), Config{SecretAddr: addr, Credentials: StaticToken("t"), DialOptions: []grpc.DialOption{plaintext}}); err == nil {
		t.Fatal("New with a plaintext transport and a bearer = nil error")
	}

	c, err := New(context.Background(), Config{SecretAddr: addr, Credentials: StaticToken("t"), Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := check(context.Background(), c.conns[0]); err != nil {
		t.Fatal(err)
	}
	if got := authz.Load(); got != "Bearer t" {
		t.Fatalf("authorization = %v, want Bearer t", got)
	}
}

type recordingAuthorization struct {
	authv1.UnimplementedAuthorizationServiceServer
	authz atomic.Value
}

func (r *recordingAuthorization) Authorize(ctx context.Context, _ *authv1.AuthorizeRequest) (*authv1.AuthorizeResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	r.authz.Store(strings.Join(md.Get("authorization"), ","))
	return &authv1.AuthorizeResponse{Allowed: true}, nil
}

func authServer(t *testing.T) (string, *recordingAuthorization) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingAuthorization{}
	srv := grpc.NewServer()
	authv1.RegisterAuthorizationServiceServer(srv, rec)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String(), rec
}

// ECO-041: AuthAddr wires the PDP and the control plane, with AuthCredentials
// (falling back to Credentials) on that connection only.
func TestNewWithAuthAddr(t *testing.T) {
	cases := []struct {
		name      string
		authCreds Credentials
		want      string
	}{
		{"AuthCredentials", StaticToken("control"), "Bearer control"},
		{"falls back to Credentials", nil, "Bearer service"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, rec := authServer(t)
			c, err := New(context.Background(), Config{
				AuthAddr: addr, Credentials: StaticToken("service"), AuthCredentials: tc.authCreds, Insecure: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if c.Control == nil || c.Secret != nil {
				t.Fatalf("Control = %v, Secret = %v", c.Control, c.Secret)
			}
			d, err := c.Authz.Authorize(context.Background(), "a:b", "*")
			if err != nil || !d.Allowed {
				t.Fatalf("Authorize = %+v, %v", d, err)
			}
			if got := rec.authz.Load(); got != tc.want {
				t.Fatalf("authorization = %v, want %s", got, tc.want)
			}
		})
	}
}
