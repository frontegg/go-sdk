// Package middleware provides a net/http authentication guard, mirroring the
// Node SDK's Express withAuthentication middleware.
package middleware

import (
	"context"
	"errors"
	"net/http"

	"github.com/frontegg/go-sdk/identity"
)

// Validator is the subset of *identity.Client the middleware needs. *identity.Client
// satisfies it.
type Validator interface {
	ValidateToken(ctx context.Context, token string, opts *identity.ValidateTokenOptions, headerType identity.AuthHeaderType) (*identity.Entity, error)
}

// Options configures the required roles and permissions.
type Options struct {
	Roles       []string
	Permissions []string
}

type contextKey struct{}

var userKey = contextKey{}

// WithAuthentication returns middleware that authenticates the request using the
// Authorization (Bearer JWT) or x-api-key header, enforces any required roles and
// permissions, and stores the decoded entity on the request context. Unauthenticated
// requests get 401; failed validation returns the error's status code (or 401).
func WithAuthentication(v Validator, opts Options) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth, ok := authHeader(r)
			if !ok {
				http.Error(w, "Unauthenticated", http.StatusUnauthorized)
				return
			}

			entity, err := v.ValidateToken(r.Context(), auth.Token, &identity.ValidateTokenOptions{
				Roles:       opts.Roles,
				Permissions: opts.Permissions,
			}, auth.Type)
			if err != nil {
				status := http.StatusUnauthorized
				var sce *identity.StatusCodeError
				if errors.As(err, &sce) {
					status = sce.StatusCode
				}
				http.Error(w, "Failed to verify authentication", status)
				return
			}

			ctx := context.WithValue(r.Context(), userKey, entity)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// UserFromContext returns the authenticated entity stored by WithAuthentication.
func UserFromContext(ctx context.Context) (*identity.Entity, bool) {
	e, ok := ctx.Value(userKey).(*identity.Entity)
	return e, ok
}

func authHeader(r *http.Request) (identity.AuthHeader, bool) {
	if token := r.Header.Get("authorization"); token != "" {
		return identity.AuthHeader{Token: token, Type: identity.JWTHeader}, true
	}
	if token := r.Header.Get("x-api-key"); token != "" {
		return identity.AuthHeader{Token: token, Type: identity.AccessTokenHeader}, true
	}
	return identity.AuthHeader{}, false
}
