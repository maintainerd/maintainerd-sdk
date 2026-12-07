package control

import (
	"context"
	"net"
	"reflect"
	"testing"

	authv1 "github.com/maintainerd/maintainerd-auth/api/gen/maintainerd/auth/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type fakeSetup struct {
	authv1.UnimplementedSetupServiceServer
}

// GetSetupStatus answers only with the bootstrap token, like auth's interceptor.
func (fakeSetup) GetSetupStatus(ctx context.Context, _ *authv1.GetSetupStatusRequest) (*authv1.GetSetupStatusResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	if got := md.Get(SetupTokenHeader); len(got) != 1 || got[0] != "boot" {
		return nil, status.Error(codes.Unauthenticated, "bad setup token")
	}
	return &authv1.GetSetupStatusResponse{IsTenantSetup: true}, nil
}

type fakeTenants struct {
	authv1.UnimplementedTenantServiceServer
}

func (fakeTenants) GetTenant(_ context.Context, req *authv1.GetTenantRequest) (*authv1.GetTenantResponse, error) {
	return &authv1.GetTenantResponse{Tenant: &authv1.Tenant{TenantId: req.GetTenantId(), Name: "acme"}}, nil
}

func clientOn(t *testing.T) *Client {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	authv1.RegisterSetupServiceServer(srv, fakeSetup{})
	authv1.RegisterTenantServiceServer(srv, fakeTenants{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return New(conn)
}

func TestNewFillsEveryService(t *testing.T) {
	c := clientOn(t)
	v := reflect.ValueOf(*c)
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).IsNil() {
			t.Errorf("Client.%s is nil", v.Type().Field(i).Name)
		}
	}
}

func TestControlCallsReachTheServices(t *testing.T) {
	c := clientOn(t)
	ctx := context.Background()

	resp, err := c.Tenants.GetTenant(ctx, &authv1.GetTenantRequest{TenantId: "t-1"})
	if err != nil || resp.GetTenant().GetTenantId() != "t-1" {
		t.Fatalf("GetTenant = %v, %v", resp, err)
	}

	if _, err := c.Setup.GetSetupStatus(ctx, &authv1.GetSetupStatusRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("without the setup token: %v, want Unauthenticated", err)
	}
	st, err := c.Setup.GetSetupStatus(WithSetupToken(ctx, "boot"), &authv1.GetSetupStatusRequest{})
	if err != nil || !st.GetIsTenantSetup() {
		t.Fatalf("with the setup token: %v, %v", st, err)
	}
}
