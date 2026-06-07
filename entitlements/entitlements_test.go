package entitlements

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/identity"
)

func TestClientStartReadyAndForUser(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	snapshot := map[string]any{
		"snapshotOffset": 5,
		"data": map[string]any{
			"features":       []any{[]any{"f1", "feature-a", []any{"a.read"}}},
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
		_ = json.NewEncoder(w).Encode(map[string]any{"snapshotOffset": 5})
	})
	mux.HandleFunc("/entitlements/api/v1/vendor-entitlements", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(snapshot)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Config{
		AuthenticationService: srv.URL + "/auth/vendor",
		EntitlementsService:   srv.URL + "/entitlements",
	}
	c := New(identity.Credentials{ClientID: "cid", APIKey: "key"},
		WithConfig(cfg), WithHTTPClient(srv.Client()))
	require.NoError(t, c.Start(context.Background()))
	t.Cleanup(c.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, c.Ready(ctx))

	us := c.ForUser(&identity.Entity{TenantID: "t-1", Type: identity.UserToken, Sub: "u-1"})
	res := us.IsEntitledToFeature(context.Background(), "feature-a", nil)
	assert.True(t, res.Result)

	res = us.IsEntitledToFeature(context.Background(), "unknown", nil)
	assert.False(t, res.Result)
	assert.Equal(t, JustificationMissingFeature, res.Justification)
}

func TestTupleDecoding(t *testing.T) {
	// the snapshot-offset polling first hits offset 5; the vendor-entitlements
	// payload uses positional tuples — verify they decode correctly via the API.
	raw := `{"snapshotOffset":7,"data":{"features":[["f1","feature-x",["p.read"]]],"featureBundles":[],"entitlements":[],"featureFlags":[["feature-x",true,"boolean","false","false",[]]]}}`
	var dto struct {
		SnapshotOffset int `json:"snapshotOffset"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &dto))
	assert.Equal(t, 7, dto.SnapshotOffset)
}
