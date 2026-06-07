package authenticator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/config"
)

func newTestAuthenticator(t *testing.T, handler http.HandlerFunc) (*Authenticator, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	a := New(
		WithConfig(config.Config{AuthenticationService: srv.URL + "/auth/vendor"}),
		WithHTTPClient(srv.Client()),
	)
	t.Cleanup(func() { _ = a.Shutdown(context.Background()) })
	return a, srv
}

func TestInitStoresToken(t *testing.T) {
	var gotBody map[string]string
	a, _ := newTestAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_ = json.NewEncoder(w).Encode(authResponse{Token: "tok-123", ExpiresIn: 3600})
	})

	require.NoError(t, a.Init(context.Background(), "cid", "key"))
	assert.Equal(t, "tok-123", a.AccessToken())
	assert.Equal(t, "cid", gotBody["clientId"])
	assert.Equal(t, "key", gotBody["secret"])
}

func TestInitRetriesOnFailure(t *testing.T) {
	t.Setenv("FRONTEGG_AUTHENTICATOR_NUMBER_OF_TRIES", "3")
	var calls int32
	a, _ := newTestAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(authResponse{Token: "ok", ExpiresIn: 3600})
	})

	require.NoError(t, a.Init(context.Background(), "cid", "key"))
	assert.Equal(t, "ok", a.AccessToken())
	assert.GreaterOrEqual(t, atomic.LoadInt32(&calls), int32(2))
}

func TestInitFailsAfterExhaustion(t *testing.T) {
	t.Setenv("FRONTEGG_AUTHENTICATOR_NUMBER_OF_TRIES", "2")
	a, _ := newTestAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	err := a.Init(context.Background(), "cid", "key")
	assert.ErrorIs(t, err, ErrAuthentication)
	assert.Empty(t, a.AccessToken())
}

func TestValidateAuthenticationRefreshesWhenExpired(t *testing.T) {
	var calls int32
	a, _ := newTestAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(authResponse{Token: "tok", ExpiresIn: 3600})
	})
	require.NoError(t, a.Init(context.Background(), "cid", "key"))

	// force expiry
	a.mu.Lock()
	a.expiry = time.Now().Add(-time.Minute)
	a.mu.Unlock()

	require.NoError(t, a.ValidateAuthentication(context.Background()))
	assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
}

func TestExpiryUsesRefreshFraction(t *testing.T) {
	a, _ := newTestAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(authResponse{Token: "tok", ExpiresIn: 1000})
	})
	before := time.Now()
	require.NoError(t, a.Init(context.Background(), "cid", "key"))

	a.mu.RLock()
	expiry := a.expiry
	a.mu.RUnlock()

	// 80% of 1000s == 800s
	delta := expiry.Sub(before)
	assert.InDelta(t, (800 * time.Second).Seconds(), delta.Seconds(), 5)
}
