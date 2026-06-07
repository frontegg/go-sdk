package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/identity"
)

type stubValidator struct {
	entity   *identity.Entity
	err      error
	gotToken string
	gotType  identity.AuthHeaderType
}

func (s *stubValidator) ValidateToken(_ context.Context, token string, _ *identity.ValidateTokenOptions, ht identity.AuthHeaderType) (*identity.Entity, error) {
	s.gotToken = token
	s.gotType = ht
	return s.entity, s.err
}

func okHandler(seen *(*identity.Entity)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e, _ := UserFromContext(r.Context())
		*seen = e
		w.WriteHeader(http.StatusOK)
	})
}

func TestNoHeaderUnauthenticated(t *testing.T) {
	v := &stubValidator{}
	rec := httptest.NewRecorder()
	var seen *identity.Entity
	WithAuthentication(v, Options{})(okHandler(&seen)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), "Unauthenticated")
}

func TestBearerTokenJWTType(t *testing.T) {
	v := &stubValidator{entity: &identity.Entity{Sub: "u-1", Type: identity.UserToken}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("authorization", "Bearer abc")
	var seen *identity.Entity
	WithAuthentication(v, Options{})(okHandler(&seen)).ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, identity.JWTHeader, v.gotType)
	require.NotNil(t, seen)
	assert.Equal(t, "u-1", seen.Sub)
}

func TestAPIKeyAccessTokenType(t *testing.T) {
	v := &stubValidator{entity: &identity.Entity{Sub: "s", Type: identity.TenantAccessToken}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("x-api-key", "key-123")
	var seen *identity.Entity
	WithAuthentication(v, Options{})(okHandler(&seen)).ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, identity.AccessTokenHeader, v.gotType)
	assert.Equal(t, "key-123", v.gotToken)
}

func TestValidationErrorUsesStatusCode(t *testing.T) {
	v := &stubValidator{err: &identity.StatusCodeError{StatusCode: 403, Message: "Insufficient role"}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("authorization", "Bearer abc")
	var seen *identity.Entity
	WithAuthentication(v, Options{Roles: []string{"admin"}})(okHandler(&seen)).ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Nil(t, seen)
}
