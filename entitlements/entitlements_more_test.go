package entitlements

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/identity"
	"github.com/frontegg/go-sdk/internal/retry"
)

func keyPair(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestForFronteggToken(t *testing.T) {
	key, pub := keyPair(t)
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	snapshot := map[string]any{
		"snapshotOffset": 1,
		"data": map[string]any{
			"features":       []any{[]any{"f1", "feature-a", []any{}}},
			"featureBundles": []any{[]any{"b1", []any{"f1"}, "false", []any{}}},
			"entitlements":   []any{[]any{"b1", "t-1", nil, future}},
			"featureFlags":   []any{},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/auth/vendor", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expiresIn": 3600})
	})
	mux.HandleFunc("/entitlements/api/v1/vendor-entitlements-snapshot-offset", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"snapshotOffset": 1})
	})
	mux.HandleFunc("/entitlements/api/v1/vendor-entitlements", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(snapshot)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Config{AuthenticationService: srv.URL + "/auth/vendor", EntitlementsService: srv.URL + "/entitlements"}
	ident := identity.New(identity.Credentials{}, identity.WithPublicKey(pub))

	c := New(identity.Credentials{ClientID: "cid", APIKey: "key"},
		WithConfig(cfg), WithHTTPClient(srv.Client()),
		WithIdentityClient(ident),
		WithOptions(Options{RefreshTimeout: time.Minute, Retry: retry.Options{NumberOfTries: 1}}),
	)
	require.NoError(t, c.Start(context.Background()))
	t.Cleanup(c.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, c.Ready(ctx))

	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": "u-1", "tenantId": "t-1", "type": "userToken",
	})
	signed, err := tok.SignedString(key)
	require.NoError(t, err)

	scoped, err := c.ForFronteggToken(ctx, signed)
	require.NoError(t, err)
	assert.True(t, scoped.IsEntitledToFeature(ctx, "feature-a", nil).Result)
}

func TestReadyContextCancelled(t *testing.T) {
	c := New(identity.Credentials{ClientID: "x", APIKey: "y"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, c.Ready(ctx), context.Canceled)
}

func TestStartAuthFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("FRONTEGG_AUTHENTICATOR_NUMBER_OF_TRIES", "1")

	c := New(identity.Credentials{ClientID: "cid", APIKey: "key"},
		WithConfig(config.Config{AuthenticationService: srv.URL}),
		WithHTTPClient(srv.Client()))
	assert.Error(t, c.Start(context.Background()))
}
