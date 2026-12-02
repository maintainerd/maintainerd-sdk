package authz

import (
	"context"
	"net/http"
	"strings"

	"github.com/maintainerd/sdk/auth"
)

// Claim keys maintainerd-auth mints beyond the registered JWT set.
const (
	// ClaimPermissions is the array of a token's entitlements, resolved by Auth from
	// roles and client permissions for the requested API audience. It is the only
	// claim that grants; "scope" is client delegation, not entitlement.
	ClaimPermissions = "permissions"
	// ClaimPermissionsByService is the service-keyed form of the same entitlements.
	// A resource server MUST read only the bucket matching its configured service
	// identity; this keeps same-named actions like "users:read:all" from colliding
	// across services when a token format carries more than one service's grants.
	ClaimPermissionsByService = "permissions_by_service"
	// ClaimSubjectType is Auth's principal-kind claim. Auth stamps it on every
	// NON-INTERACTIVE token it mints ("service" and "client" for the client-credentials
	// grant, "device" for RFC 8628, "ciba" for OIDC CIBA, "exchange" for RFC 8693) and
	// leaves it ABSENT on an interactive authorization-code login — which is why its
	// absence is evidence rather than ignorance. See ActorKindFromClaims.
	ClaimSubjectType = "sub_type"
	// ClaimService is Auth's service-identity claim: the name of the service a
	// machine client is bound to. Its presence is the single most reliable marker of
	// an m2m caller, because Auth stamps it only when the authenticated client has a
	// service behind it, and it is on Auth's reserved-claim list so a client-configured
	// claim mapper cannot forge one.
	ClaimService = "svc"
	// ClaimTenantSlug is a fallback tenant claim for non-Auth tokens; Auth itself mints
	// only tenant_id, which auth.Claims.Tenant already carries.
	ClaimTenantSlug = "tenant_slug"
)

// The sub_type values Auth mints, classified. Anything Auth adds later that is not
// listed is treated as a machine — see ActorKindFromClaims.
var machineSubjectTypes = map[string]struct{}{
	"service":  {}, // a client bound to a registered service identity
	"client":   {}, // client_credentials with no service binding
	"exchange": {}, // RFC 8693 token exchange: the actor is a delegating client
}

var humanSubjectTypes = map[string]struct{}{
	"user":   {}, // stamped explicitly where Auth knows it is a person
	"device": {}, // RFC 8628: a human approving on a second screen
	"ciba":   {}, // OIDC CIBA: a human approving out of band
}

// SDKVerify adapts an sdk/auth.Verifier (JWKS + issuer + audience) to a VerifyFunc.
// This is the one-call path from the SDK's existing verifier to MRN-aware
// enforcement:
//
//	v, _ := auth.NewVerifier(ctx, jwksURL, issuer, audience)
//	guard := authz.Guard{Mode: authz.ModeEnforced, Verify: authz.SDKVerify(v), Permissions: perms}
//
// Resolve wires this automatically; use it directly only when the verifier is built
// elsewhere.
func SDKVerify(v *auth.Verifier) VerifyFunc {
	return SDKVerifyForService(v, "")
}

// SDKVerifyForService adapts an sdk/auth.Verifier and filters service-keyed
// permission claims to the named service. The verifier still performs the primary
// security boundary: issuer and audience validation. The service name only selects
// the matching bucket when Auth mints structured permission claims.
func SDKVerifyForService(v *auth.Verifier, service string) VerifyFunc {
	return func(ctx context.Context, token string) (*Principal, error) {
		verify := v.Verify
		if r, ok := ctx.Value(httpRequestKey{}).(*http.Request); ok {
			verify = func(string) (*auth.Claims, error) { return v.VerifyRequest(r) } // Bearer or DPoP+proof
		}
		c, err := verify(token)
		if err != nil {
			return nil, err
		}
		return PrincipalFromClaimsForService(c, service), nil
	}
}

// PrincipalFromClaims reduces verified JWT claims to a Principal. Grants come from
// the "permissions" array only: Auth resolves it from the subject's roles and the
// client's own permissions for the token's API audience. The "scope" string is kept
// in Scopes for HasScope and audit, but grants nothing (ECO-019).
//
// It is exported so a service verifying tokens another way (introspection, a cached
// policy bundle, a test double) produces an identical Principal instead of
// re-deriving the mapping.
func PrincipalFromClaims(c *auth.Claims) *Principal {
	return PrincipalFromClaimsForService(c, "")
}

// PrincipalFromClaimsForService is PrincipalFromClaims plus service-bucket
// filtering. Flat "permissions" are already scoped by the verified token audience;
// "permissions_by_service" is intentionally ignored unless the caller supplies the
// service identity that owns the bucket.
func PrincipalFromClaimsForService(c *auth.Claims, service string) *Principal {
	if c == nil {
		return nil
	}
	p := &Principal{Subject: c.Subject, Tenant: c.Tenant, ResourceService: strings.TrimSpace(service)}

	var perms []string
	appendClaimStrings(&perms, c.Raw[ClaimPermissions])
	appendServiceClaimStrings(&perms, c.Raw[ClaimPermissionsByService], service)
	p.Scopes = append(append(p.Scopes, c.Scopes...), perms...)
	// Only permissions grant (ECO-019): "scope" is what the client may ask for, an
	// operator-edited allow-list, so a scope string must never authorize by itself.
	p.Grants = ParseGrants(perms)
	p.Kind = ActorKindFromClaims(c.Raw)

	if p.Tenant == "" {
		if t, _ := c.Raw[ClaimTenantSlug].(string); t != "" {
			p.Tenant = t
		}
	}
	return p
}

func appendServiceClaimStrings(dst *[]string, raw any, service string) {
	service = strings.TrimSpace(service)
	if service == "" {
		return
	}
	switch m := raw.(type) {
	case map[string]any:
		appendClaimStrings(dst, m[service])
	case map[string][]string:
		appendClaimStrings(dst, m[service])
	}
}

func appendClaimStrings(dst *[]string, raw any) {
	switch values := raw.(type) {
	case []any:
		for _, entry := range values {
			if s, ok := entry.(string); ok && strings.TrimSpace(s) != "" {
				*dst = append(*dst, s)
			}
		}
	case []string:
		for _, entry := range values {
			if strings.TrimSpace(entry) != "" {
				*dst = append(*dst, entry)
			}
		}
	}
}

// ActorKindFromClaims classifies a verified token as a machine identity or a human,
// from the claims Auth actually mints. It is exported because the classification is
// now load-bearing in two places — the audit trail's actor_kind column and the
// surface guard's actor constraint (Actor) — and both must reach the same answer.
//
// THE RULE, positive evidence first:
//
//  1. an "svc" claim  -> service. Auth stamps it only for a client bound to a service
//     identity, and it is a reserved claim, so it cannot be mapped in by a client.
//  2. sub_type in {service, client, exchange} -> service.
//  3. sub_type in {user, device, ciba} -> user.
//  4. any OTHER non-empty sub_type -> service. A value this SDK does not recognise is
//     a flow it does not understand, and treating an unknown flow as a human is the
//     direction that opens a user-only administrative surface.
//  5. no "svc" and no sub_type -> user.
//
// RULE 5 IS THE ONE THAT NEEDS THE ARGUMENT, because it used to read the other way
// ("anything not explicitly a user is a service"). That default was written when the
// classification only fed the audit column, where over-reporting "service" is the
// harmless direction. It is wrong now, and it was already producing a wrong audit
// trail: maintainerd-auth does NOT stamp sub_type on the interactive
// authorization-code + PKCE login the consoles use, so under the old default EVERY
// signed-in human was recorded as a service — collapsing exactly the distinction the
// actor_kind column exists to preserve. Meanwhile every machine path Auth has DOES
// stamp something: client_credentials always sets "client" or "service", workload
// federation sets "service", device and CIBA set their own. So "neither claim
// present" is not an unknown caller, it is the shape of an interactive login, and
// rule 4 keeps the genuinely unknown cases on the machine side.
//
// A service that mints its own tokens some other way should set Principal.Kind
// itself rather than rely on this; an empty Kind is refused by every constrained
// surface (Actor.Permits), which is the fail-closed direction.
// A nil map reads as "neither claim present" — rule 5 — because indexing a nil map is
// legal and yields the zero value, and a verified token that carries no extra claims
// at all has the same shape as an interactive login.
func ActorKindFromClaims(raw map[string]any) string {
	if strings.TrimSpace(stringClaim(raw, ClaimService)) != "" {
		return ActorKindService
	}
	subjectType := strings.ToLower(strings.TrimSpace(stringClaim(raw, ClaimSubjectType)))
	if subjectType == "" {
		return ActorKindUser
	}
	if _, human := humanSubjectTypes[subjectType]; human {
		return ActorKindUser
	}
	if _, machine := machineSubjectTypes[subjectType]; machine {
		return ActorKindService
	}
	// Rule 4: a sub_type this SDK does not recognise is a flow it does not
	// understand, and the safe reading of "I do not know what this is" on a
	// user-only administrative surface is "not a human".
	return ActorKindService
}

// stringClaim reads a claim that should be a string, tolerating the absence.
func stringClaim(raw map[string]any, key string) string {
	s, _ := raw[key].(string)
	return s
}
