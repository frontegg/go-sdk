package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/config"
)

// identityServer wires up auth, public-key, and vendor-only access-token routes.
func identityServer(t *testing.T, pub string, routes map[string]http.HandlerFunc) (config.Config, *http.Client) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/vendor", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "vendor-tok", "expiresIn": 3600})
	})
	mux.HandleFunc("/identity/resources/configurations/v1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"publicKey": pub})
	})
	for pattern, h := range routes {
		mux.HandleFunc(pattern, h)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Config{
		AuthenticationService: srv.URL + "/auth/vendor",
		IdentityService:       srv.URL + "/identity",
	}
	return cfg, srv.Client()
}

func TestAccessTokenActiveIDPath(t *testing.T) {
	key, pub := newKeyPair(t)
	cfg, httpc := identityServer(t, pub, map[string]http.HandlerFunc{
		"/identity/resources/vendor-only/users/access-tokens/v1/active": func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode([]string{"token-sub", "other"})
		},
	})
	c := New(Credentials{ClientID: "cid", APIKey: "key"}, WithConfig(cfg), WithHTTPClient(httpc))

	token := signToken(t, key, map[string]any{"sub": "token-sub", "tenantId": "t", "type": "userAccessToken", "userId": "u-9"})
	entity, err := c.ValidateToken(context.Background(), token, nil, AccessTokenHeader)
	require.NoError(t, err)
	assert.Equal(t, "token-sub", entity.Sub)
	assert.Equal(t, "u-9", entity.ID())
}

func TestAccessTokenInactiveRejected(t *testing.T) {
	key, pub := newKeyPair(t)
	cfg, httpc := identityServer(t, pub, map[string]http.HandlerFunc{
		"/identity/resources/vendor-only/users/access-tokens/v1/active": func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode([]string{"someone-else"})
		},
	})
	c := New(Credentials{ClientID: "cid", APIKey: "key"}, WithConfig(cfg), WithHTTPClient(httpc))

	token := signToken(t, key, map[string]any{"sub": "token-sub", "tenantId": "t", "type": "userAccessToken"})
	_, err := c.ValidateToken(context.Background(), token, nil, AccessTokenHeader)
	assert.ErrorIs(t, err, ErrFailedToAuthenticate)
}

func TestAccessTokenWithRolesAndPermissions(t *testing.T) {
	key, pub := newKeyPair(t)
	var entityCalls int32
	cfg, httpc := identityServer(t, pub, map[string]http.HandlerFunc{
		"/identity/resources/vendor-only/users/access-tokens/v1/token-sub": func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&entityCalls, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"roles": []string{"admin"}, "permissions": []string{"read"}})
		},
	})
	c := New(Credentials{ClientID: "cid", APIKey: "key"}, WithConfig(cfg), WithHTTPClient(httpc))

	token := signToken(t, key, map[string]any{"sub": "token-sub", "tenantId": "t", "type": "userAccessToken"})
	entity, err := c.ValidateToken(context.Background(), token, &ValidateTokenOptions{Permissions: []string{"read"}}, AccessTokenHeader)
	require.NoError(t, err)
	assert.Equal(t, []string{"admin"}, entity.Roles)
	assert.Equal(t, []string{"read"}, entity.Permissions)

	// second call should hit the cache, not the server
	_, err = c.ValidateToken(context.Background(), token, &ValidateTokenOptions{Permissions: []string{"read"}}, AccessTokenHeader)
	require.NoError(t, err)
	assert.Equal(t, int32(1), atomic.LoadInt32(&entityCalls))
}

func TestAccessTokenAPITokensDisabled(t *testing.T) {
	key, pub := newKeyPair(t)
	cfg, httpc := identityServer(t, pub, map[string]http.HandlerFunc{
		"/identity/resources/vendor-only/tenants/access-tokens/v1/active": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{apiTokensDisabledError}})
		},
	})
	c := New(Credentials{ClientID: "cid", APIKey: "key"}, WithConfig(cfg), WithHTTPClient(httpc))

	token := signToken(t, key, map[string]any{"sub": "s", "tenantId": "t", "type": "tenantAccessToken"})
	_, err := c.ValidateToken(context.Background(), token, nil, AccessTokenHeader)
	assert.ErrorIs(t, err, ErrFailedToAuthenticate)
}
