package authz

import (
	"context"
	"errors"
	"fmt"

	authv1 "github.com/maintainerd/maintainerd-auth/api/gen/maintainerd/auth/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Principal types AuthorizeFor accepts (AuthorizeRequest.principal_type).
const (
	PrincipalService = "service"
	PrincipalUser    = "user"
)

// ErrPDPUnavailable means auth could not evaluate the decision (gRPC Unavailable).
// The Decision returned with it is a deny: callers fail closed.
var ErrPDPUnavailable = errors.New("authz: PDP unavailable")

// Decision is the PDP's answer. The zero value is a deny.
type Decision struct {
	Allowed           bool
	Reason            string
	PolicyVersion     string   // version of the principal's policy set that was evaluated
	MatchedStatements []string // the deciding deny, or every matching allow
}

// PDP asks auth's policy decision point, maintainerd.auth.v1.AuthorizationService
// (docs/integration/core.md §6): default deny, explicit deny wins. Every error is
// returned with a deny, so a caller that only reads Decision.Allowed fails closed.
type PDP struct {
	client authv1.AuthorizationServiceClient
}

// NewPDP builds a PDP client on a connection to auth's gRPC listener. The
// connection must carry the caller's service token (sdk.Config.AuthAddr does).
func NewPDP(conn grpc.ClientConnInterface) *PDP {
	return &PDP{client: authv1.NewAuthorizationServiceClient(conn)}
}

// Authorize asks whether the caller may perform action on the resource MRN.
func (p *PDP) Authorize(ctx context.Context, action, resource string) (Decision, error) {
	return p.ask(ctx, &authv1.AuthorizeRequest{Action: action, Resource: resource})
}

// AuthorizeFor asks about another principal of the caller's tenant: a service name
// (PrincipalService) or a user UUID (PrincipalUser). The caller needs
// policy:decision:query on that principal, or auth answers PermissionDenied.
func (p *PDP) AuthorizeFor(ctx context.Context, principalType, principal, action, resource string) (Decision, error) {
	return p.ask(ctx, &authv1.AuthorizeRequest{
		PrincipalType: principalType, Principal: principal, Action: action, Resource: resource,
	})
}

func (p *PDP) ask(ctx context.Context, req *authv1.AuthorizeRequest) (Decision, error) {
	resp, err := p.client.Authorize(ctx, req)
	if err != nil {
		if status.Code(err) == codes.Unavailable {
			return Decision{}, fmt.Errorf("%w: %w", ErrPDPUnavailable, err)
		}
		return Decision{}, fmt.Errorf("authz: authorize: %w", err)
	}
	return Decision{
		Allowed:           resp.GetAllowed(),
		Reason:            resp.GetReason(),
		PolicyVersion:     resp.GetPolicyVersion(),
		MatchedStatements: resp.GetMatchedStatements(),
	}, nil
}
