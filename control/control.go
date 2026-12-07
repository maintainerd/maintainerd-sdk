// Package control is the typed client for the maintainerd-auth gRPC services
// that maintainerd core drives as the platform's control plane
// (docs/integration/core.md in maintainerd-auth): the one-time bootstrap and the
// provisioning RPCs of its §3 and §5. The stubs are auth's published module
// github.com/maintainerd/maintainerd-auth/api (ECO-040).
//
// Build it with sdk.Config.AuthAddr, which dials with transport security and
// attaches the control token to every call. Auth refuses these RPCs unless it
// runs with CONTROL_PLANE_ENABLED and the caller's policy allows the action.
package control

import (
	"context"

	authv1 "github.com/maintainerd/maintainerd-auth/api/gen/maintainerd/auth/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// Client holds one typed client per control-plane service, all on the same
// connection. Errors are gRPC statuses; core.md §7 says which codes to retry.
type Client struct {
	Setup            authv1.SetupServiceClient // bootstrap: use WithSetupToken
	Tenants          authv1.TenantServiceClient
	TenantSettings   authv1.TenantSettingServiceClient
	Services         authv1.ServiceServiceClient // also GetMyPolicyBundle (authz.BundleSource)
	APIs             authv1.APIServiceClient
	Permissions      authv1.PermissionServiceClient
	Policies         authv1.PolicyServiceClient
	Roles            authv1.RoleServiceClient
	Clients          authv1.ClientServiceClient
	WorkloadIdentity authv1.WorkloadIdentityFederationServiceClient
	Introspection    authv1.OAuthIntrospectionServiceClient
}

// New builds the clients on a connection to auth's gRPC listener.
func New(conn grpc.ClientConnInterface) *Client {
	return &Client{
		Setup:            authv1.NewSetupServiceClient(conn),
		Tenants:          authv1.NewTenantServiceClient(conn),
		TenantSettings:   authv1.NewTenantSettingServiceClient(conn),
		Services:         authv1.NewServiceServiceClient(conn),
		APIs:             authv1.NewAPIServiceClient(conn),
		Permissions:      authv1.NewPermissionServiceClient(conn),
		Policies:         authv1.NewPolicyServiceClient(conn),
		Roles:            authv1.NewRoleServiceClient(conn),
		Clients:          authv1.NewClientServiceClient(conn),
		WorkloadIdentity: authv1.NewWorkloadIdentityFederationServiceClient(conn),
		Introspection:    authv1.NewOAuthIntrospectionServiceClient(conn),
	}
}

// SetupTokenHeader is the metadata key SetupService authenticates with.
const SetupTokenHeader = "x-setup-token"

// WithSetupToken returns ctx carrying auth's SETUP_BOOTSTRAP_TOKEN for the
// SetupService bootstrap calls. Bootstrap runs before core's control client
// exists, so dial it without AuthCredentials.
func WithSetupToken(ctx context.Context, token string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, SetupTokenHeader, token)
}
