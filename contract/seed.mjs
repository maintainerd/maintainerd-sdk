#!/usr/bin/env node
// Seeds a fresh maintainerd-auth (contract/compose.yml) for the contract tests
// (ECO-027), through its public APIs only, the way auth's own Playwright suite
// seeds its stack (web/e2e/global-setup.ts):
//
//   1. bootstrap over gRPC with SETUP_BOOTSTRAP_TOKEN in x-setup-token, as core
//      does (the control plane is on, so REST setup is refused): the tenant, the
//      control service "core" with a narrow policy, its private_key_jwt control
//      client, and the admin;
//   2. the admin enrols TOTP and signs in with it (management writes need acr=2);
//   3. an API (identifier https://core.maintainerd.local, the audience the docs'
//      snippets use);
//   4. three clients linked to that API: an m2m client with
//      a secret, an m2m client with private_key_jwt, and an SPA (code + PKCE);
//   5. a user who has completed the forced first password change.
//
// Every credential is generated here, per run. Writes the MAINTAINERD_CONTRACT_*
// variables the contract tests read as KEY=VALUE lines to the file named by the
// first argument (e.g. $GITHUB_ENV), the private_key_jwt key to the second and the
// control client's key to the third. Node built-ins, plus grpcurl (pinned by
// digest, run with docker) for the gRPC bootstrap over the mTLS files in
// CONTRACT_TLS_DIR.
//
//   SETUP_BOOTSTRAP_TOKEN=… CONTRACT_TLS_DIR=… node contract/seed.mjs contract/.env pkjwt.pem control.pem
import { createHmac, generateKeyPairSync, randomBytes } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { appendFileSync, writeFileSync } from 'node:fs'

const [outFile, keyFile, controlKeyFile] = process.argv.slice(2)
if (!outFile || !keyFile || !controlKeyFile) {
  console.error('usage: seed.mjs <env-out-file> <pkjwt-key-out-file> <control-key-out-file>')
  process.exit(2)
}
const setupToken = process.env.SETUP_BOOTSTRAP_TOKEN
if (!setupToken) throw new Error('SETUP_BOOTSTRAP_TOKEN is required')
const tlsDir = process.env.CONTRACT_TLS_DIR
if (!tlsDir) throw new Error('CONTRACT_TLS_DIR is required')
const GRPC = process.env.MAINTAINERD_CONTRACT_GRPC_ADDR ?? 'localhost:50051'
const GRPCURL = 'fullstorydev/grpcurl:v1.9.3@sha256:085e183ca334eb4e81ca81ee12cbb2b2737505d1d77f5e33dabc5d066593d998'
// The control policy's only action: the contract tests expect tenant:read allowed
// and anything else denied.
const CONTROL_ACTIONS = ['tenant:read']

const ISSUER = process.env.MAINTAINERD_CONTRACT_ISSUER ?? 'http://localhost:8081' // public API
const PRIVATE = process.env.MAINTAINERD_CONTRACT_PRIVATE_API ?? 'http://localhost:8080' // setup + management
const CONSOLE_HOST = 'localhost' // host of APP_FRONTEND_CONSOLE_HOSTNAME in compose.yml
const AUDIENCE = 'https://core.maintainerd.local'
const SCOPES = ['core:read', 'core:write']
const SPA_ORIGIN = 'http://localhost:5173'

const secret = (n = 18) => randomBytes(n).toString('base64url')
const ADMIN = { username: 'contract-admin', email: 'admin@contract.test', password: `Ca-${secret()}-9!` }

async function call(method, url, { token, body, headers = {} } = {}) {
  const h = { ...headers }
  if (token) h.Authorization = `Bearer ${token}`
  if (body !== undefined) h['Content-Type'] = 'application/json'
  const res = await fetch(url, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) })
  const text = await res.text()
  if (!res.ok) throw new Error(`${method} ${url} -> ${res.status}: ${text}`)
  return text ? JSON.parse(text).data : undefined
}

// RFC 6238 TOTP (SHA-1, 30 s, 6 digits) from the base32 secret auth returns at enrolment.
function totp(base32, step) {
  let bits = ''
  for (const ch of base32.replace(/=+$/, '').toUpperCase()) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch).toString(2).padStart(5, '0')
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const mac = createHmac('sha1', key).update(counter).digest()
  const o = mac[mac.length - 1] & 0x0f
  return ((mac.readUInt32BE(o) & 0x7fffffff) % 1e6).toString().padStart(6, '0')
}
const step = () => Math.floor(Date.now() / 30_000)

// One SetupService call over mutual TLS. The token travels in the environment,
// not on the command line.
function setup(method, body) {
  const out = execFileSync(
    'docker',
    ['run', '--rm', '--network', 'host', '--user', `${process.getuid()}:${process.getgid()}`,
      '-v', `${tlsDir}:/tls:ro`, '-e', 'SETUP_BOOTSTRAP_TOKEN', GRPCURL,
      '-cacert', '/tls/ca.pem', '-cert', '/tls/client.pem', '-key', '/tls/client-key.pem',
      '-expand-headers', '-H', 'x-setup-token: ${SETUP_BOOTSTRAP_TOKEN}',
      '-d', JSON.stringify(body), GRPC, `maintainerd.auth.v1.SetupService/${method}`],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] },
  )
  return JSON.parse(out)
}

const login = (clientId, username, password) =>
  call('POST', `${ISSUER}/api/v1/login?client_id=${encodeURIComponent(clientId)}`, { body: { username, password } })

// 1. Bootstrap over gRPC, in the order docs/integration/core.md §3 gives.
if (setup('GetSetupStatus', {}).isSetupComplete) throw new Error('auth is already set up: the seed needs an empty database (docker compose down -v)')
const tenant = setup('CreateTenant', { name: 'contract', display_name: 'Contract tests' })
setup('RegisterControlService', { name: 'core', display_name: 'Contract core', allowed_actions: CONTROL_ACTIONS })
const control = generateKeyPairSync('rsa', { modulusLength: 2048 })
const controlKid = `control-${secret(6)}`
const controlClient = setup('EnsureControlClient', {
  name: 'contract-control',
  service_name: 'core',
  jwks: JSON.stringify({ keys: [{ ...control.publicKey.export({ format: 'jwk' }), kid: controlKid, use: 'sig', alg: 'RS256' }] }),
})
setup('CreateAdmin', { ...ADMIN, fullname: 'Contract admin' })
setup('CompleteSetup', {})
const consoleClientId = (await call('GET', `${PRIVATE}/api/v1/tenant?domain=${CONSOLE_HOST}`)).client.client_id

// 2. acr=2 operator token: enrol TOTP with the code of step-1, sign in with the current one.
const first = await login(consoleClientId, ADMIN.username, ADMIN.password)
const { secret: totpSecret } = await call('POST', `${ISSUER}/api/v1/mfa/totp/enroll`, { token: first.access_token, body: {} })
await call('POST', `${ISSUER}/api/v1/mfa/totp/verify`, { token: first.access_token, body: { code: totp(totpSecret, step() - 1) } })
const challenge = await login(consoleClientId, ADMIN.username, ADMIN.password)
const op = (
  await call('POST', `${ISSUER}/api/v1/login/mfa/verify?client_id=${encodeURIComponent(consoleClientId)}`, {
    body: { mfa_challenge_token: challenge.mfa_challenge_token, method: 'totp', code: totp(totpSecret, step()) },
  })
).access_token
const mgmt = (method, path, body) => call(method, `${PRIVATE}/api/v1${path}`, { token: op, body })

// 3. The API, under a service as auth requires. No permissions: auth lets a grantor
//    grant only permissions it holds, and nothing holds a newly created one.
const service = await mgmt('POST', '/services', {
  name: 'contract-core',
  display_name: 'Contract core',
  description: 'Resource server of the SDK contract tests',
  version: '1',
  status: 'active',
})
const api = await mgmt('POST', '/apis', {
  name: 'contract-core',
  display_name: 'Contract core API',
  description: 'Audience of the SDK contract tests',
  status: 'active',
  service_id: service.service_id,
  identifier: AUDIENCE,
})

// 4. Clients, each linked to the API.
const providerId = (await mgmt('GET', '/identity_providers?page=1&limit=10')).rows[0].identity_provider_id
async function client(name, clientType, config, uris = {}) {
  const created = await mgmt('POST', '/clients', {
    name,
    display_name: `Contract ${name}`,
    client_type: clientType,
    domain: new URL(SPA_ORIGIN).hostname,
    status: 'active',
    identity_provider_id: providerId,
    config,
  })
  const uuid = created.client.client_id
  for (const [type, uri] of Object.entries(uris)) await mgmt('POST', `/clients/${uuid}/uris`, { type, uri })
  await mgmt('POST', `/clients/${uuid}/apis`, { api_ids: [api.api_id] })
  return { clientId: created.client.identifier, secret: created.credentials?.client_secret }
}

const m2m = await client('contract-m2m', 'm2m', {
  grant_types: ['client_credentials'],
  token_endpoint_auth_method: 'client_secret_post',
  allowed_scopes: SCOPES,
})
if (!m2m.secret) throw new Error('the m2m client came back without a secret')

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const kid = `contract-${secret(6)}`
const pkjwt = await client('contract-pkjwt', 'm2m', {
  grant_types: ['client_credentials'],
  token_endpoint_auth_method: 'private_key_jwt',
  allowed_scopes: SCOPES,
  jwks: { keys: [{ ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' }] },
})

const spa = await client(
  'contract-spa',
  'spa',
  {
    grant_types: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_method: 'none',
    allowed_scopes: ['openid', 'profile', 'email', 'offline_access', ...SCOPES],
    require_consent: false,
  },
  { redirect_uri: `${SPA_ORIGIN}/auth/callback`, logout_uri: `${SPA_ORIGIN}/logged-out` },
)

// 5. A user as an admin creates one, past the forced first password change.
const user = { username: 'contract-user', password: `Cu-${secret()}-7!` }
const initial = `Ci-${secret()}-3!`
const created = await mgmt('POST', '/users', { username: user.username, email: 'user@contract.test', password: initial, status: 'active' })
await mgmt('PATCH', `/users/${created.user_id}/verify-email`, {})
const ticket = (await login(spa.clientId, user.username, initial)).password_change_params
if (!ticket) throw new Error('expected the forced password change on the first sign-in')
await call('POST', `${ISSUER}/api/v1/login/password-change?${new URLSearchParams(ticket)}`, { body: { new_password: user.password } })

writeFileSync(keyFile, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 })
writeFileSync(controlKeyFile, control.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 })
const out = {
  MAINTAINERD_CONTRACT_ISSUER: ISSUER,
  MAINTAINERD_CONTRACT_TENANT_ID: tenant.tenantId,
  MAINTAINERD_CONTRACT_TENANT_NAME: tenant.name,
  MAINTAINERD_CONTRACT_CONTROL_CLIENT_ID: controlClient.oauthClientId,
  MAINTAINERD_CONTRACT_CONTROL_KEY_ID: controlKid,
  MAINTAINERD_CONTRACT_CONTROL_KEY_FILE: controlKeyFile,
  MAINTAINERD_CONTRACT_AUDIENCE: AUDIENCE,
  MAINTAINERD_CONTRACT_CLIENT_ID: m2m.clientId,
  MAINTAINERD_CONTRACT_CLIENT_SECRET: m2m.secret,
  MAINTAINERD_CONTRACT_PKJWT_CLIENT_ID: pkjwt.clientId,
  MAINTAINERD_CONTRACT_PKJWT_KEY_ID: kid,
  MAINTAINERD_CONTRACT_PKJWT_KEY_FILE: keyFile,
  MAINTAINERD_CONTRACT_SPA_CLIENT_ID: spa.clientId,
  MAINTAINERD_CONTRACT_SPA_REDIRECT_URI: `${SPA_ORIGIN}/auth/callback`,
  MAINTAINERD_CONTRACT_USERNAME: user.username,
  MAINTAINERD_CONTRACT_PASSWORD: user.password,
}
// Generated, but still credentials: keep them out of the CI log.
if (process.env.GITHUB_ACTIONS) for (const v of [m2m.secret, user.password]) console.log(`::add-mask::${v}`)
appendFileSync(outFile, Object.entries(out).map(([k, v]) => `${k}=${v}\n`).join(''))
console.log(`seeded tenant ${tenant.tenantId}: control ${controlClient.oauthClientId}, m2m ${m2m.clientId}, pkjwt ${pkjwt.clientId}, spa ${spa.clientId}, user ${user.username}`)
