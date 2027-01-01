# Frontegg Go SDK — Design Spec

**Date:** 2026-06-07
**Status:** Approved (brainstorming) — implementation in progress
**Module:** `github.com/frontegg/go-sdk`
**Mirrors:** `github.com/frontegg/nodejs-sdk` (`@frontegg/client`)

## Goal

Build a Go backend SDK that mirrors the full feature set of the Frontegg Node.js
SDK, using idiomatic Go (errors as values, interfaces over classes, `net/http`
middleware, `context.Context`, goroutine-safe). Behavior parity with the Node SDK
is the bar; structure follows Go conventions.

## Decisions (locked)

| Topic | Decision |
|---|---|
| Scope | Full 1:1 mirror of all components |
| Idioms | Idiomatic Go (not a literal transliteration) |
| Middleware | `net/http` stdlib (`func(http.Handler) http.Handler`) |
| Module path | `github.com/frontegg/go-sdk`, standalone repo |
| Entitlements engine | Port the `entitlements-javascript-commons` evaluation engine to Go |
| Context object | Root `frontegg.Client` struct + a package-level default for middleware convenience (replaces Node's global `FronteggContext` singleton) |
| Redis | One `go-redis/v9` backend (Node's `redis` + `ioredis` collapse into one); `cache.Cache` interface stays open for custom backends |
| JWT | `github.com/golang-jwt/jwt/v5`, RS256, PEM public key |
| HTTP | `net/http` with a configurable `*http.Client` and base URL |
| Logging | `log/slog`, injectable, with a default logger (replaces winston) |
| Token refresh | goroutine + `time.Timer`; `Shutdown(ctx)` to stop (replaces `setTimeout`) |
| Tests | stdlib `testing` + `testify` + `net/http/httptest`; e2e behind `//go:build e2e` |

## Package layout

```
go-sdk/
  go.mod
  frontegg.go            // root Client + package-level default (Init convenience)
  config/                // service URLs + base URL from env, with defaults
  authenticator/         // M2M vendor auth, token auto-refresh, goroutine-safe
  httpclient/            // authenticated REST wrapper over *http.Client
  identity/
    identity.go          // IdentityClient: ValidateToken, ValidateIdentityOnToken
    types.go             // entity/token type hierarchy
    resolvers/           // access-token + authorization resolvers, TokenResolver iface
    stepup/              // step-up validator + ACR/AMR constants
    errors.go            // typed errors (StatusCodeError, ErrInsufficientRole, ...)
  entitlements/
    entitlements.go      // EntitlementsClient (snapshot refresh, Ready/Destroy)
    userscoped.go        // IsEntitledTo / IsEntitledToFeature / IsEntitledToPermission
    engine/              // PORTED entitlements-commons evaluation engine
    storage/             // in-memory snapshot cache + mappers
  audits/                // AuditsClient
  events/                // EventsClient
  hostedlogin/           // HostedLoginClient (OAuth authorize + code exchange)
  cache/                 // access-token cache: Cache iface + in-memory + redis
  middleware/            // WithAuthentication net/http middleware
  internal/
    retry/               // retry-with-jitter (mirrors utils/retry)
    logger/              // slog-based default logger, pluggable
```

## Cross-cutting design

- **Errors as values.** Each Node exception maps to a Go error type.
  `StatusCodeError{StatusCode int; Message string}` (implements `error`), plus
  typed errors `ErrFailedToAuthenticate`, `ErrInsufficientRole`,
  `ErrInsufficientPermission`, `ErrInvalidTokenType`, `ErrMissingACR`,
  `ErrMissingAMR`, `ErrMaxAgeExceeded`, supporting `errors.Is`/`errors.As`.
- **`context.Context`** is the first argument of every network-calling method.
- **No global singletons by default.** `frontegg.Client` holds credentials/options
  and constructs sub-clients. A package-level default (`frontegg.Init(...)`,
  `frontegg.Default()`) exists only so `middleware` can work with zero wiring,
  mirroring Node's `IdentityClient.getInstance()` convenience.
- **Goroutine safety.** `authenticator` (token + refresh) and `identity`
  (public-key cache) guard shared state with mutexes.
- **Config.** `config.Load()` reads the same `FRONTEGG_*` env vars with identical
  defaults, returned as a struct injected into clients.

## Behavior parity notes

- **Authenticator:** vendor auth at `${base}/auth/vendor` with retry
  (`FRONTEGG_AUTHENTICATOR_NUMBER_OF_TRIES`, default 3, 0.5–5s jitter); refresh
  scheduled at 80% of the sliding window (`expiresIn * 0.8`).
- **HttpClient:** injects `x-access-token`; supports the `frontegg-vendor-host`
  header rewrite of `api` in the base URL; `Get/Post/Put/Delete/Patch`.
- **IdentityClient:** two-resolver chain (authorization → access-token);
  `ValidateToken(ctx, token, opts, type)` and `ValidateIdentityOnToken`;
  `withRolesAndPermissions`; step-up (`acr`/`amr`/`maxAge`); public key fetched
  from `${identity}/resources/configurations/v1/.well-known/jwks.json` and cached.
- **Middleware:** reads `authorization` (Bearer → JWT) then `x-api-key`
  (→ AccessToken); 401 when no header, `StatusCodeError.StatusCode` (else 401) on
  failure; decoded entity stored on the request via a `context.Context` value
  (replaces Express `req.frontegg`); `id` derived per token type.
- **Audits/Events/HostedLogin:** identical endpoints/payloads. HostedLogin builds
  the `/oauth/authorize` URL and exchanges the code at `${oauth}/token` with Basic
  auth `clientId:apiKey`, decoding the access token into a user.
- **Entitlements:** snapshot polling + in-memory cache; `ForUser(entity)`,
  `ForFronteggToken(ctx, token)`; `IsEntitledTo{,Feature,Permission}` returning
  `{Result bool; Justification string}`. The local rule/condition/treatment
  evaluation engine is ported from `entitlements-javascript-commons`.

## Testing strategy

- **Unit:** `_test.go` per package using `net/http/httptest` to stub Frontegg
  APIs; `testify` for assertions. Every Node `*.spec.ts` scenario gets a Go
  counterpart.
- **E2E:** `//go:build e2e` suite reading the same env as `.env.e2e.example`
  (mirrors `src/__e2e__`).

## Build order (dependency-sequenced phases)

1. **Foundation** — module, config, logger, retry, errors, authenticator,
   httpclient, cache interface + in-memory.
2. **Identity** — types, resolvers, step-up, JWT verification, IdentityClient.
3. **Middleware** — `WithAuthentication`.
4. **Simple clients** — Audits, Events, HostedLogin.
5. **Redis cache backend** — go-redis.
6. **Entitlements** — engine port (own research pass against published
   `entitlements-javascript-commons` source) + storage + client + user-scoped.
7. **Polish** — README, examples, CI workflow.

## Known constraints

- Go toolchain installed during this work (`go1.26.4`).
- `node_modules` is not present in the Node repo, so the entitlements engine
  source for phase 6 will be pulled from the published package / GitHub.
