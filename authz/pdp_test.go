package authz

import (
	"context"
	"errors"
	"net"
	"testing"

	authv1 "github.com/maintainerd/maintainerd-auth/api/gen/maintainerd/auth/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type fakeAuthorization struct {
	authv1.UnimplementedAuthorizationServiceServer
	got  *authv1.AuthorizeRequest
	resp *authv1.AuthorizeResponse
	err  error
}

func (f *fakeAuthorization) Authorize(_ context.Context, req *authv1.AuthorizeRequest) (*authv1.AuthorizeResponse, error) {
	f.got = req
	return f.resp, f.err
}

func pdpOn(t *testing.T, f *fakeAuthorization) *PDP {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	authv1.RegisterAuthorizationServiceServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return NewPDP(conn)
}

func TestPDPAuthorizeMapsTheDecision(t *testing.T) {
	f := &fakeAuthorization{resp: &authv1.AuthorizeResponse{
		Allowed: true, Reason: "matched allow", PolicyVersion: "v3", MatchedStatements: []string{"read"},
	}}
	p := pdpOn(t, f)

	d, err := p.Authorize(context.Background(), "storage:object:read", "mrn:storage:acme::bucket/photos")
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed || d.Reason != "matched allow" || d.PolicyVersion != "v3" || len(d.MatchedStatements) != 1 || d.MatchedStatements[0] != "read" {
		t.Fatalf("decision = %+v", d)
	}
	if f.got.GetAction() != "storage:object:read" || f.got.GetResource() != "mrn:storage:acme::bucket/photos" || f.got.GetPrincipal() != "" {
		t.Fatalf("request = %v, want the caller (empty principal)", f.got)
	}
}

func TestPDPAuthorizeForSendsThePrincipal(t *testing.T) {
	f := &fakeAuthorization{resp: &authv1.AuthorizeResponse{}}
	p := pdpOn(t, f)

	d, err := p.AuthorizeFor(context.Background(), PrincipalUser, "0190-user", "doc:read", "mrn:app:acme::doc/1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed {
		t.Fatal("an empty response must be a deny")
	}
	if f.got.GetPrincipalType() != "user" || f.got.GetPrincipal() != "0190-user" || f.got.GetAction() != "doc:read" {
		t.Fatalf("request = %v", f.got)
	}
}

// ECO-041: Unavailable is a deny, recognisable as ErrPDPUnavailable.
func TestPDPUnavailableFailsClosed(t *testing.T) {
	p := pdpOn(t, &fakeAuthorization{err: status.Error(codes.Unavailable, "database down")})

	d, err := p.Authorize(context.Background(), "a:b", "*")
	if d.Allowed {
		t.Fatal("Unavailable returned an allow")
	}
	if !errors.Is(err, ErrPDPUnavailable) {
		t.Fatalf("err = %v, want ErrPDPUnavailable", err)
	}
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("code = %v, want the wrapped status kept", status.Code(err))
	}
}

func TestPDPOtherErrorsDenyWithoutUnavailable(t *testing.T) {
	p := pdpOn(t, &fakeAuthorization{err: status.Error(codes.PermissionDenied, "no policy:decision:query")})

	d, err := p.AuthorizeFor(context.Background(), PrincipalService, "billing", "a:b", "*")
	if d.Allowed || err == nil || errors.Is(err, ErrPDPUnavailable) {
		t.Fatalf("decision = %+v, err = %v; want a deny with a non-Unavailable error", d, err)
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %v", status.Code(err))
	}
}
