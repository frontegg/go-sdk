<div align="center">
<h3>Frontegg Go SDK</h3>
<p>Backend Go client for the Frontegg platform — an idiomatic Go mirror of <a href="https://github.com/frontegg/nodejs-sdk"><code>@frontegg/client</code></a>.</p>
</div>

---

## Installation

```bash
go get github.com/frontegg/go-sdk
```

Requires Go 1.24+.

## Overview

The SDK mirrors the Node SDK feature-for-feature, in idiomatic Go:

| Component | Package |
|---|---|
| Vendor (M2M) authentication | `authenticator` |
| Authenticated REST client | `httpclient` |
| JWT / access-token validation, step-up | `identity` |
| `net/http` auth middleware | `middleware` |
| Entitlements (local rule engine) | `entitlements` (+ `entitlements/engine`) |
| Audit logs | `audits` |
| Events | `events` |
| Hosted login (OAuth) | `hostedlogin` |
| Access-token cache | `cache`, `cache/redisstore` |
| Aggregate entry point | `frontegg` (root) |

Conventions: errors are returned as values (`errors.Is`/`errors.As` supported);
every network call takes a `context.Context`; all clients are safe for
concurrent use. Service URLs come from the same `FRONTEGG_*` environment
variables as the Node SDK.

## Quick start

```go
package main

import (
	"context"
	"net/http"

	"github.com/frontegg/go-sdk"
	"github.com/frontegg/go-sdk/middleware"
)

func main() {
	// Package-level default for the middleware (mirrors FronteggContext.init).
	frontegg.Init(frontegg.Credentials{
		ClientID: "<YOUR_CLIENT_ID>",
		APIKey:   "<YOUR_API_KEY>",
	})

	mux := http.NewServeMux()
	protected := frontegg.WithAuthentication(middleware.Options{
		Roles:       []string{"admin"},
		Permissions: []string{"read"},
	})
	mux.Handle("/protected", protected(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := middleware.UserFromContext(r.Context())
		_ = user // user.ID(), user.Roles, etc.
		w.WriteHeader(http.StatusOK)
	})))

	_ = http.ListenAndServe(":8080", mux)
}
```

## Validating a token manually

```go
c := frontegg.New(frontegg.Credentials{ClientID: id, APIKey: key})
ident := c.Identity()

user, err := ident.ValidateToken(ctx, bearerToken, &identity.ValidateTokenOptions{
	Roles:                   []string{"admin"},
	WithRolesAndPermissions: true,
	StepUp:                  &identity.StepUpOptions{MaxAge: 3600},
}, identity.JWTHeader)
```

## REST API

```go
auth := c.NewAuthenticator()
_ = auth.Init(ctx, id, key)
http := c.HTTPClient(auth, httpclient.WithBaseURL("https://api.frontegg.com"))

resp, err := http.Post(ctx, "identity/resources/auth/v1/user",
	map[string]string{"email": "john@acme.com", "password": "..."},
	map[string]string{"frontegg-vendor-host": "acme.frontegg"},
)
```

## Audits

```go
audits := c.Audits()
_ = audits.Init(ctx, "<CLIENT_ID>", "<AUDITS_KEY>")

_ = audits.SendAudit(ctx, audits.SendAuditParams{
	TenantID: "my-tenant-id",
	Severity: audits.SeverityMedium,
	Fields:   map[string]any{"user": "info@frontegg.com", "action": "Login", "ip": "1.2.3.4"},
})

page, _ := audits.GetAudits(ctx, audits.GetAuditsParams{TenantID: "my-tenant-id", Offset: 0, Count: 50})
```

## Hosted login (OAuth, PKCE)

The hosted-login flow uses PKCE (required by OAuth 2.1). `RequestAuthorize`
returns a `code_verifier` that you must persist (e.g. in the user's session,
keyed by `state`) and pass back to `CodeExchange`.

```go
hl := c.HostedLogin("https://app.acme.com/oauth/callback")

req, err := hl.RequestAuthorize(ctx, "some-state")
// Redirect the user to req.URL, and store req.CodeVerifier keyed by req.State.

// ...later, on the callback request, with ?code= and ?state= from the query:
res, err := hl.CodeExchange(ctx, code, state, savedCodeVerifier)
// res.User, res.AccessToken, res.RefreshToken
```

## Entitlements

```go
ent := c.Entitlements()
if err := ent.Start(ctx); err != nil { /* ... */ }
defer ent.Close()
_ = ent.Ready(ctx) // wait for the first snapshot

scoped, _ := ent.ForFronteggToken(ctx, token)
res := scoped.IsEntitledToFeature(ctx, "my-feature", nil)
if res.Result {
	// entitled
}
```

### Access-token cache

The in-memory cache is the default. For Redis, use `cache/redisstore`:

```go
import (
	"github.com/redis/go-redis/v9"
	"github.com/frontegg/go-sdk/cache/redisstore"
)

rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
store := redisstore.New[MyType](rdb) // satisfies cache.Cache[MyType]
```

## Testing

```bash
go test ./...           # unit tests
go test -tags e2e ./... # e2e (requires FRONTEGG_* env, see .env.e2e.example)
```

## License

See [LICENSE.md](LICENSE.md).
