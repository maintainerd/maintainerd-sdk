# maintainerd-sdk

The **client SDK** for maintainerd — the one library external apps and
maintainerd's own services import to **call** maintainerd's **product services**
(the `aws-sdk-go` / `boto3` analog). It wires typed service clients, attaches
identity, and verifies system-Auth (IAM) tokens.

## Scope — product services, not the control plane

The SDK exposes the services an app **consumes** — auth (verify), secret, and
future ones (storage, database, …) — exactly the AWS line: `aws-sdk-go` ships
S3/DynamoDB clients, **not** AWS's internal control plane. So the SDK does **not**
contain core's AgentGateway, the docker runtime, or orchestration — those
are internal wiring that lives in the consuming service (e.g. the agent) or in
the internal [`maintainerd-kit`](https://github.com/maintainerd/maintainerd-kit),
never here. Auth's gRPC surface is a product service, so the SDK does cover it:
the PDP for every platform service, and the bootstrap and provisioning RPCs core
makes as auth's control-plane client
([below](#auths-pdp-and-control-plane)).

Two distinct concerns, kept separate:

1. **Client SDK — this repo.** How apps *call* product services and authenticate.
   Used by external apps *and* by maintainerd services.
2. **Service kit — [`maintainerd-kit`](https://github.com/maintainerd/maintainerd-kit)
   (`github.com/maintainerd/kit`).** The DRY *server-side* framework (config,
   logging, server bootstrap, the auth **PEP** middleware, secret provider, setup)
   — how you *build & operate* a service. Different product, different consumers.

## Usage

```go
client, _ := sdk.New(ctx, sdk.Config{
    SecretAddr:   "secret.example:9092",        // maintainerd-secret (a product service)
    AuthJWKSURL:  "https://identity-api.auth.local/.well-known/jwks.json",
    AuthIssuer:   "https://identity-api.auth.local", // auth's APP_PUBLIC_HOSTNAME (discovery "issuer")
    AuthAudience: "orders-api",                      // this API's identifier
    Credentials:  sdk.StaticToken(serviceToken), // attached to every call
    // TLS: &tls.Config{...},  // nil = TLS with the system roots
    // Insecure: true,         // plaintext, local development only
})
defer client.Close()

val, _ := client.Secret.Get(ctx, "db/password")
```

gRPC connections use TLS unless `Insecure: true` is set, and gRPC refuses to send
`Credentials` over a plaintext channel otherwise. A credential that fails to mint
fails the call with its own error; no anonymous request is sent.

### Identity — verifying and authenticating

- **Callees verify** with `client.Auth` (or `auth.Verifier`): a JWKS/JWT check
  against Auth's public keys. It needs Auth's JWKS URL, issuer and your API's
  audience (all three are required: Auth signs every tenant's and client's tokens
  with one key, so without `aud` any of them would pass), never the Auth codebase.
  Only access tokens pass (header `typ: at+jwt` per RFC 9068, and `token_type`
  `access_token`/`DPoP`; ID, refresh and
  logout tokens are refused); RS256, PS256 and ES256 are accepted; exp/nbf get a
  30s leeway (`Verifier.Leeway`). `Claims.Tenant` is Auth's `tenant_id`.
  `Claims.HasPermission` + `auth.RequirePermission` check the `permissions`
  array (what the caller holds); `Claims.HasScope` + `auth.RequireScope` check
  only the `scope` claim (what the client may ask for). `sdk/authz` grants from
  `permissions` only; a scope string never authorizes.
- **Tenant pinning** (recommended for resource servers): every tenant's tokens
  share Auth's issuer and signing keys, so a resource server that serves one
  tenant should set `Verifier.ExpectedTenant` to that tenant's UUID. A token whose
  `tenant_id` is missing or different is then refused like any invalid token
  (401). Unset, any tenant's token for your audience passes.
- **DPoP**: a DPoP-bound token (`cnf.jkt`) is refused as `Bearer`; `Middleware`
  accepts `Authorization: DPoP <token>` with a valid `DPoP` proof (RFC 9449).
  Proof replay is tracked per process; set `Verifier.ReplayCache` (e.g. Redis
  `SET NX` with an expiry) so replicas share it.
  Errors carry `WWW-Authenticate` per RFC 6750. `Verifier.Ready()` reports whether
  Auth's keys are loaded (use it in readiness probes).
- **Callers attach a token** via `Credentials` (the SigV4 analog):
  - `StaticToken` / `Anonymous`
  - `ClientCredentials` — OAuth2 client_credentials (a secret-holding client)
  - `PrivateKeyJWT` — RFC 7523 client assertion (the client keeps the private
    key; Auth holds only the public JWKS)
  - Both cache the token and replace it `RefreshSkew` before expiry (default 30s).
    Token errors quote only Auth's OAuth error or the HTTP status, never the
    assertion, secret or response body.
- **`auth.Discover`** resolves Auth's endpoints from its issuer (no hardcoding).

<!-- snippet: readme/middleware -->
```go
// protect an HTTP surface with system-Auth
mux.Handle("/api/", client.Auth.Middleware(apiHandler))
```

### Authorization — MRN-aware route enforcement

`sdk/auth` answers *"is this token valid, and does it carry scope X"*. `sdk/authz`
answers the question that actually gates a resource: **may THIS principal perform
THIS action on THIS resource?**

Auth is the policy **authority** (PDP); **every service enforces authorization
itself** (PEP) — a service must run standalone with no gateway in front of it, only
the service knows its own resource ownership, and traffic arrives from peers and
agents that never passed a gateway. `sdk/authz` is that enforcement point, written
once here so every service *and* every third-party resource server guards routes
identically.

Two layers, two different questions:

1. **The surface guard** (`Guard.Middleware`, `Guard.UnaryInterceptor`,
   `Guard.StreamInterceptor`) — is the caller authenticated, is this surface one the
   service decided a `Rule` for, is this **class** of caller allowed on it, and does
   the caller hold the permission the surface actually needs? The route/method `Map`
   doubles as an **allowlist**: an unmapped surface is denied even to a valid token,
   so adding a route without deciding its permission fails closed.
2. **The operation check** (`Principal.Allows`) — MRN-level, in the handler, against
   the target resource. This is what makes "may read staging, must not read prod"
   expressible at all, and it is where an operation that needs a *second* permission
   enforces it.

**The route guard must name the permission the surface really performs.** It runs
*first*, so a deliberately weak "baseline" there is the check an attacker meets at the
door — and a new handler on the same segment that forgets its layer-2 check inherits
that weakness silently. Declare a surface **exactly** (`Map.Exact`) wherever a segment
mixes privileges; keep the segment pair (`Map.Routes`) only where the whole segment
genuinely is *"browse these, manage these"*.

<!-- snippet: readme/authz -->
```go
perms := authz.Map{
    Prefix: "/api/v1/",
    // Exact method + path wins over the segment pair. The "secrets" noun carries a
    // listing, a write, a reveal and a destroy — one pair could only be as strong as
    // the weakest of them.
    Exact: map[string]authz.Rule{
        "POST /api/v1/secrets/reveal":  {Permission: "secret:GetSecret"},
        "POST /api/v1/secrets":         {Permission: "secret:PutSecret"},
        "POST /api/v1/secrets/destroy": {Permission: "secret:DeleteSecret", Actor: authz.ActorUserOnly},
    },
    Routes: map[string]authz.Perms{
        // Reads are fine for a workload; creating a project is console work.
        "projects": {Read: "secret:ReadMetadata", Write: "secret:ManageProject",
            WriteActor: authz.ActorUserOnly},
    },
    Methods:              map[string]string{"/…/SecretService/Reveal": "secret:GetSecret"},
    MethodActors:         map[string]authz.Actor{"/…/SecretService/DestroySecret": authz.ActorUserOnly},
    OperationPermissions: []string{"secret:GetSecret", "secret:PutSecret"},
    BlanketActions:       []string{"secret:Admin"},
    ExemptPaths:          []string{"/healthz", "/api/v1/setup"},
}

guard, err := authz.Resolve(ctx, authz.Config{
    JWKSURL: jwksURL, Issuer: issuer, Audience: audience,
    Development: appEnv == "development",
    Service:     "secret",
    ServiceMRN:  "mrn:secret:maintainerd::service/secret-1",
}, perms)
guard.LogBanner()

mux.Handle("/api/v1/", guard.Middleware(apiHandler))
grpc.NewServer(
    grpc.UnaryInterceptor(guard.UnaryInterceptor()),
    grpc.StreamInterceptor(guard.StreamInterceptor()),
)

// in a handler — the check that matters
p, _ := authz.FromContext(r.Context())
if !p.Allows("secret:GetSecret", targetMRN) { /* 403 */ }
```

`Audience` is the hard resource-API boundary and `Service` is the service bucket selected from
structured permission claims. A permission string is not globally unique; the SDK checks it only
after the token has passed issuer/audience verification and, when configured, the MRN service
segment matches the service being accessed.

**The grant grammar.** One entry of a token's `permissions` claim:

| Form | Meaning |
|---|---|
| `secret:ReadMetadata` | the action, **service-wide** (equivalent to `=mrn:secret:*:*:*`) |
| `secret:GetSecret=mrn:secret:acme:billing:secret/staging/*` | the action, **narrowed** to the MRN pattern |

Only the `permissions` array grants. Auth resolves it from roles and client
permissions for the token's API audience. The `scope` string is the client's
operator-edited allow-list, so a `core:admin` or `*` placed there grants nothing.

**Service-to-service and browser-to-backend are checked distinctly.** A permission
answers *"may this principal do X"*; the **actor kind** answers *"should this class of
caller be doing X at all"* — and only the second can say that a **stolen m2m
credential**, whose grants are entirely real, still has no business creating a project
or reading the audit trail, or that a browser session has no business on a path that
exists for a workload to fetch its own configuration.

| Constraint | Accepts | Use for |
|---|---|---|
| `ActorAny` *(zero value)* | every authenticated caller | anything a console operator **and** a workload legitimately do — reveal, describe, list, batch get |
| `ActorUserOnly` | `Principal.Kind == "user"` | administrative console surfaces — project/environment/folder management, webhooks, rotation policy, audit read, destroy |
| `ActorServiceOnly` | `Principal.Kind == "service"` | a path that exists only for a workload |

A refusal carries the distinct `authz.DenyActorKind` code (`actor_kind_not_permitted`)
rather than `insufficient_permission`: *"you lack a grant"* is fixed by granting it, a
workload driving the console surface is not a permissions problem at all. The status
stays **403** / `PermissionDenied` — the reason differs, the answer does not, and a
distinct status would only tell a prober *why*. The check runs **before** the
permission check, so a wrong-class caller never gets handed the name of the grant it
would need.

Classification (`authz.ActorKindFromClaims`) comes from the **verified** claims only:
an `svc` claim, or `sub_type` ∈ `{service, client, exchange}`, is a machine;
`{user, device, ciba}` is a human; an *unrecognised* `sub_type` falls to the machine
side; and **neither claim present** is a human, because Auth stamps `sub_type` on every
non-interactive grant and leaves it absent on the interactive authorization-code login
the consoles use. A constrained surface **fails closed** on a principal whose `Kind` is
empty.

**Registration cannot drift from enforcement.** `Map.DeclaredPermissions()` derives
the exact permission list setup registers in Auth from the same map the guard
enforces. Hand-listing it at the registration site is how you get a silent, total API
outage — the guard demands a permission that exists nowhere in Auth, so no token can
carry it and every call 403s.

**The mode ladder** (`authz.Resolve`) is fail-closed: fully configured → `Enforced`;
unconfigured in development → `DevOpen` with a loud banner naming every disabled
guard; unconfigured anywhere else → `Unavailable` (503 / `codes.Unavailable`). There
is no fourth rung where a partial configuration guesses.

### Auth's PDP and control plane

With `AuthAddr` set, `sdk.New` dials maintainerd-auth's gRPC listener (`:50051`)
and fills `client.Authz` (the PDP) and `client.Control` (the control-plane
services core drives, `docs/integration/core.md` in maintainerd-auth). The typed
stubs are auth's published module `github.com/maintainerd/maintainerd-auth/api`
(ECO-040).

- **Token.** Auth's gRPC accepts only a token minted **with no audience**
  (`aud == client_id`), from a client linked to a service (`svc` claim). That is
  not the token another service accepts, so `AuthCredentials` replaces
  `Credentials` on this connection.
- **Transport.** With the control plane on (`CONTROL_PLANE_ENABLED`, which
  `ServiceService`, `TenantService` and the rest need), auth requires mutual TLS:
  put core's client certificate in `TLS`.

<!-- snippet: readme/pdp -->
```go
// core's control token: no Audience, auth's gRPC accepts only aud == client_id
control, err := sdk.PrivateKeyJWT(sdk.PrivateKeyJWTConfig{
	TokenEndpoint: tokenEndpoint,
	ClientID:      controlClientID, // EnsureControlClient's oauth_client_id
	PrivateKeyPEM: controlKeyPEM,
})
if err != nil {
	return false, "", err
}
client, err := sdk.New(ctx, sdk.Config{
	AuthAddr:        authAddr, // e.g. "auth.internal:50051"
	AuthCredentials: control,
	TLS:             mtls, // core's client certificate: auth requires mutual TLS
})
if err != nil {
	return false, "", err
}
defer client.Close()

// the PDP: every error, ErrPDPUnavailable included, comes with a deny
d, err := client.Authz.Authorize(ctx, "tenant:read", tenantMRN)
if err != nil {
	return false, "", err
}

// a control-plane RPC
t, err := client.Control.Tenants.GetTenant(ctx, &authv1.GetTenantRequest{TenantId: tenantID})
if err != nil {
	return false, "", err
}
```

- **PDP** (`authz.PDP`): `Authorize(ctx, action, resource)` asks about the
  caller. `AuthorizeFor(ctx, authz.PrincipalUser, userUUID, action, resource)`
  asks about another principal, which needs `policy:decision:query` on it. The
  `Decision` carries `Allowed`, `Reason`, `PolicyVersion` and
  `MatchedStatements`. **It fails closed:** every error returns a deny, and
  gRPC `Unavailable` is `authz.ErrPDPUnavailable`.
- **Policy bundle** (`authz.BundleSource`), for local evaluation:
  `authz.NewBundleSource(client.Control.Services, authz.BundleSourceConfig{})`.
  - `Run(ctx)` refreshes every 30 s, sending the last ETag so an unchanged
    bundle costs a `not_modified`.
  - Call `Refresh(ctx)` on the `iam.policy.updated`,
    `iam.service.policy.assigned` and `iam.service.policy.removed` events.
  - `Bundle()` serves the last good bundle for `MaxStale` (2 min by default)
    after the last successful refresh, then returns `authz.ErrBundleStale`:
    treat that as a deny.
  - Auth serves `GetMyPolicyBundle` only with the control plane on (IAM-031).
- **Control plane** (`control.Client`): one typed client per service.
  - The services: `Setup`, `Tenants`, `TenantSettings`, `Services`, `APIs`,
    `Permissions`, `Policies`, `Roles`, `Clients`, `WorkloadIdentity` and
    `Introspection`.
  - Errors are gRPC statuses. Retry only `Unavailable` and `ResourceExhausted`
    (core.md §7 and §9).
  - Bootstrap runs before core's control client exists. Use a client with no
    `AuthCredentials`, and pass the setup token per call:
    `client.Control.Setup.CreateTenant(control.WithSetupToken(ctx, bootstrapToken), req)`.

## Packages

- `sdk` — the aggregate `Client`, `Config`, `Credentials`, token sources
  (`StaticToken`, `Anonymous`, `ClientCredentials`, `PrivateKeyJWT`)
- `sdk/secret` — client for maintainerd-secret `SecretService`
- `sdk/control` — typed clients for maintainerd-auth's control-plane gRPC services
  (bootstrap and provisioning, for core), and `WithSetupToken`
- `sdk/auth` — token verification, scope checks, HTTP middleware, OIDC discovery
- `sdk/authz` — MRN-aware permission enforcement: the grant grammar, the
  exact-route / segment / method allowlist, the user-vs-service actor constraint,
  HTTP middleware + gRPC interceptors, the `Enforced`/`DevOpen`/`Unavailable` mode
  ladder, and `DeclaredPermissions()`; plus auth's PDP (`PDP`) and the policy
  bundle cache (`BundleSource`)
- `sdk/mrn` — the `mrn:<service>:<tenant>:<project>:<resource-path>` parser and
  segment-aware matcher (wildcards never span a colon, so a grant for tenant `acme`
  can never reach `acmecorp`). stdlib-only

`sdk/authz` is **additive**: `auth.Verifier`, `auth.Claims.HasScope` and
`auth.RequireScope` are unchanged and remain correct for surfaces whose only question
is "does this token carry scope X". Plug an existing verifier into the new guard with
one call — `authz.SDKVerify(v)`.

## Multi-repo note

The secret client wraps a copy of maintainerd-secret's generated stubs
(`secret/internal`). Auth's stubs come from its published module
`github.com/maintainerd/maintainerd-auth/api`, pinned in `go.mod` (a pseudo-version
until auth tags its first `api/vX.Y.Z`; see the TODO there).

## Contract test

`contract_test.go` runs the SDK against a real maintainerd-auth: discovery, a
`client_credentials` mint for an API audience, `Verifier` (issuer, audience,
`ExpectedTenant`, plus wrong-audience, wrong-issuer and wrong-tenant refusals),
introspection, revocation, `PrivateKeyJWT`, and a user's token from the
authorization code + PKCE flow (verified, `UserInfo`, and its ID token refused as
an access token). `contract_grpc_test.go` runs `Authz`, `BundleSource` (with its
ETag round trip) and `Control.Tenants` against auth's gRPC listener over mutual TLS
with a `private_key_jwt` control token, and checks that an unreachable PDP is a
deny. `snippets_test.go` runs the Go blocks of this README marked
`<!-- snippet: <name> -->`, held verbatim in that file (`TestReadmeSnippetsMatch`
fails when the two drift). Both skip unless `MAINTAINERD_CONTRACT_ISSUER` is set;
CI runs them on every PR and nightly (`.github/workflows/contract.yml`).

`contract/up.sh` starts the pinned auth image from `contract/compose.yml` (needs
Docker, openssl and Node for `contract/seed.mjs`) with the control plane on and a
throwaway CA, server and client certificate for its gRPC listener. It bootstraps
auth over gRPC the way core does (`SetupService`, through `grpcurl` pinned by
digest), then seeds the rest through the management API with credentials generated
for the run, and writes the variables to `contract/.env`:

```sh
contract/up.sh
set -a; . contract/.env; set +a
go test -race -count=1 -run 'Contract|ReadmeSnippets' -v .
contract/down.sh
```

To use your own auth instead, create an API, an `m2m` client linked to it, and
note the tenant's UUID, then set `MAINTAINERD_CONTRACT_ISSUER`, `_CLIENT_ID`,
`_CLIENT_SECRET`, `_AUDIENCE` and `_TENANT_ID` (and `SSL_CERT_FILE` for a local
CA). The doc comment of `TestContractAgainstLiveAuth` lists the optional ones, and
that of `TestContractPDPAndControlPlane` the gRPC ones.
