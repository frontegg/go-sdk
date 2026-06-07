package authenticator

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitInvalidResponseBody(t *testing.T) {
	t.Setenv("FRONTEGG_AUTHENTICATOR_NUMBER_OF_TRIES", "1")
	a, _ := newTestAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	})
	err := a.Init(context.Background(), "cid", "key")
	assert.ErrorIs(t, err, ErrAuthentication)
}

func TestInvalidTriesEnvFallsBackToDefault(t *testing.T) {
	t.Setenv("FRONTEGG_AUTHENTICATOR_NUMBER_OF_TRIES", "not-a-number")
	calls := 0
	a, _ := newTestAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"token":"t","expiresIn":3600}`))
	})
	require.NoError(t, a.Init(context.Background(), "cid", "key"))
	assert.Equal(t, 1, calls)
}

func TestValidateAuthenticationNoRefreshWhenFresh(t *testing.T) {
	calls := 0
	a, _ := newTestAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"token":"t","expiresIn":3600}`))
	})
	require.NoError(t, a.Init(context.Background(), "cid", "key"))
	require.NoError(t, a.ValidateAuthentication(context.Background()))
	assert.Equal(t, 1, calls, "fresh token should not trigger a refresh")
}

func TestShutdownStopsRefresh(t *testing.T) {
	a, _ := newTestAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"token":"t","expiresIn":3600}`))
	})
	require.NoError(t, a.Init(context.Background(), "cid", "key"))
	require.NoError(t, a.Shutdown(context.Background()))
	assert.NoError(t, a.Shutdown(context.Background())) // idempotent
}
