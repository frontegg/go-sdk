package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStatusCodeErrorCarriesCode(t *testing.T) {
	err := newInsufficientRole()
	var sce *StatusCodeError
	require.True(t, errors.As(err, &sce))
	assert.Equal(t, 403, sce.StatusCode)
	assert.True(t, errors.Is(err, ErrInsufficientRole))
}

func TestVerifyAndDecodeValid(t *testing.T) {
	key, pub := newKeyPair(t)
	token := signToken(t, key, map[string]any{
		"sub": "user-1", "tenantId": "t-1", "type": "userToken",
		"roles": []string{"admin"}, "permissions": []string{"read"},
	})
	entity, err := verifyAndDecode(token, pub)
	require.NoError(t, err)
	assert.Equal(t, "user-1", entity.Sub)
	assert.Equal(t, UserToken, entity.Type)
	assert.Equal(t, []string{"admin"}, entity.Roles)
}

func TestVerifyAndDecodeWrongKey(t *testing.T) {
	key, _ := newKeyPair(t)
	_, otherPub := newKeyPair(t)
	token := signToken(t, key, map[string]any{"sub": "u", "type": "userToken"})
	_, err := verifyAndDecode(token, otherPub)
	assert.ErrorIs(t, err, ErrFailedToAuthenticate)
}

func TestVerifyAndDecodeExpired(t *testing.T) {
	key, pub := newKeyPair(t)
	token := signToken(t, key, map[string]any{
		"sub": "u", "type": "userToken", "exp": time.Now().Add(-time.Hour).Unix(),
	})
	_, err := verifyAndDecode(token, pub)
	assert.ErrorIs(t, err, ErrFailedToAuthenticate)
}

func TestValidateTokenJWTSuccess(t *testing.T) {
	key, pub := newKeyPair(t)
	c := New(Credentials{}, WithPublicKey(pub))
	token := signToken(t, key, map[string]any{
		"sub": "user-1", "tenantId": "t-1", "type": "userToken",
		"roles": []string{"admin"}, "permissions": []string{"read"},
	})
	entity, err := c.ValidateToken(context.Background(), "Bearer "+token, nil, JWTHeader)
	require.NoError(t, err)
	assert.Equal(t, "user-1", entity.Sub)
	assert.Equal(t, "user-1", entity.ID())
}

func TestValidateTokenRoleEnforcement(t *testing.T) {
	key, pub := newKeyPair(t)
	c := New(Credentials{}, WithPublicKey(pub))
	token := signToken(t, key, map[string]any{
		"sub": "u", "tenantId": "t", "type": "userToken",
		"roles": []string{"viewer"}, "permissions": []string{},
	})
	_, err := c.ValidateToken(context.Background(), token, &ValidateTokenOptions{Roles: []string{"admin"}}, JWTHeader)
	assert.ErrorIs(t, err, ErrInsufficientRole)
}

func TestValidateTokenPermissionSuccess(t *testing.T) {
	key, pub := newKeyPair(t)
	c := New(Credentials{}, WithPublicKey(pub))
	token := signToken(t, key, map[string]any{
		"sub": "u", "tenantId": "t", "type": "userToken",
		"roles": []string{"viewer"}, "permissions": []string{"read", "write"},
	})
	entity, err := c.ValidateToken(context.Background(), token, &ValidateTokenOptions{Permissions: []string{"write"}}, JWTHeader)
	require.NoError(t, err)
	assert.Equal(t, "u", entity.Sub)
}

func TestValidateTokenWrongTypeForHeader(t *testing.T) {
	key, pub := newKeyPair(t)
	c := New(Credentials{}, WithPublicKey(pub))
	// an access-token type presented on the JWT (authorization) resolver
	token := signToken(t, key, map[string]any{"sub": "u", "tenantId": "t", "type": "userAccessToken"})
	_, err := c.ValidateToken(context.Background(), token, nil, JWTHeader)
	assert.ErrorIs(t, err, ErrInvalidTokenType)
}

func TestValidateTokenStepUp(t *testing.T) {
	key, pub := newKeyPair(t)
	c := New(Credentials{}, WithPublicKey(pub))
	token := signToken(t, key, map[string]any{
		"sub": "u", "tenantId": "t", "type": "userToken",
		"acr": stepUpACRValue, "amr": []string{"mfa", "otp"},
	})
	_, err := c.ValidateToken(context.Background(), token, &ValidateTokenOptions{StepUp: &StepUpOptions{}}, JWTHeader)
	require.NoError(t, err)

	bad := signToken(t, key, map[string]any{"sub": "u", "tenantId": "t", "type": "userToken"})
	_, err = c.ValidateToken(context.Background(), bad, &ValidateTokenOptions{StepUp: &StepUpOptions{}}, JWTHeader)
	assert.ErrorIs(t, err, ErrMissingACR)
}
