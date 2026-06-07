package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/config"
)

func TestErrorMessagesAndCodes(t *testing.T) {
	cases := []struct {
		err  *StatusCodeError
		code int
		msg  string
	}{
		{newFailedToAuthenticate(), 401, "Failed to verify authentication"},
		{newInsufficientPermission(), 403, "Failed to verify authentication"},
		{newInsufficientRole(), 403, "Insufficient role"},
		{newInvalidTokenType(), 400, "Invalid token type"},
		{newMaxAgeExceeded(), 401, "Max age exceeded"},
		{newMissingACR("acr-val"), 401, "Missing ACR: acr-val"},
		{newMissingAMR(), 401, "AMR is missing"},
	}
	for _, c := range cases {
		assert.Equal(t, c.code, c.err.StatusCode)
		assert.Equal(t, c.msg, c.err.Error())
	}
	assert.True(t, errors.Is(newInsufficientPermission(), ErrInsufficientPermission))
}

func TestEntityIDVariants(t *testing.T) {
	assert.Equal(t, "s", (&Entity{Type: UserToken, Sub: "s"}).ID())
	assert.Equal(t, "c", (&Entity{Type: UserAPIToken, CreatedByUserID: "c"}).ID())
	assert.Equal(t, "u", (&Entity{Type: UserAccessToken, UserID: "u"}).ID())
	assert.Equal(t, "", (&Entity{Type: TenantAccessToken}).ID())
	assert.Equal(t, "", (&Entity{Type: TenantAPIToken}).ID())
}

func TestValidateRolesAndPermissionsNilOpts(t *testing.T) {
	assert.NoError(t, validateRolesAndPermissions(&Entity{}, nil))
}

func TestValidateIdentityOnTokenUsesFirstResolver(t *testing.T) {
	key, pub := newKeyPair(t)
	// auth server needed because ValidateIdentityOnToken sets up the access resolver
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expiresIn": 3600})
	}))
	t.Cleanup(srv.Close)

	c := New(Credentials{ClientID: "cid", APIKey: "key"},
		WithConfig(config.Config{AuthenticationService: srv.URL, IdentityService: srv.URL + "/identity"}),
		WithHTTPClient(srv.Client()),
		WithPublicKey(pub),
	)

	token := signToken(t, key, map[string]any{"sub": "u-1", "tenantId": "t-1", "type": "userToken"})
	entity, err := c.ValidateIdentityOnToken(context.Background(), token, nil)
	require.NoError(t, err)
	assert.Equal(t, "u-1", entity.Sub)
}

func TestValidateIdentityOnTokenInvalidReturnsError(t *testing.T) {
	key, pub := newKeyPair(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expiresIn": 3600})
	}))
	t.Cleanup(srv.Close)

	c := New(Credentials{ClientID: "cid", APIKey: "key"},
		WithConfig(config.Config{AuthenticationService: srv.URL, IdentityService: srv.URL + "/identity"}),
		WithHTTPClient(srv.Client()),
		WithPublicKey(pub),
	)
	// a tenantAccessToken is rejected by the authorization resolver (wrong type) and
	// the access resolver path will also fail (no active id) -> error returned.
	token := signToken(t, key, map[string]any{"sub": "s", "tenantId": "t", "type": "tenantAccessToken"})
	_, err := c.ValidateIdentityOnToken(context.Background(), token, nil)
	assert.Error(t, err)
}
