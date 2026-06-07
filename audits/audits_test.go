package audits

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/config"
)

func newClient(t *testing.T, mux *http.ServeMux) *Client {
	t.Helper()
	mux.HandleFunc("/auth/vendor", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expiresIn": 3600})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Config{
		AuthenticationService: srv.URL + "/auth/vendor",
		AuditsService:         srv.URL + "/audits",
		MetadataService:       srv.URL + "/metadata",
	}
	c := New(WithConfig(cfg), WithHTTPClient(srv.Client()))
	require.NoError(t, c.Init(context.Background(), "cid", "key"))
	return c
}

func TestSendAudit(t *testing.T) {
	mux := http.NewServeMux()
	var gotBody map[string]any
	var gotTenant, gotToken string
	mux.HandleFunc("/audits", func(w http.ResponseWriter, r *http.Request) {
		gotTenant = r.Header.Get("frontegg-tenant-id")
		gotToken = r.Header.Get("x-access-token")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusCreated)
	})
	c := newClient(t, mux)

	err := c.SendAudit(context.Background(), SendAuditParams{
		TenantID: "t-1", Severity: SeverityMedium,
		Fields: map[string]any{"user": "info@frontegg.com", "action": "Login"},
	})
	require.NoError(t, err)
	assert.Equal(t, "t-1", gotTenant)
	assert.Equal(t, "tok", gotToken)
	assert.Equal(t, "t-1", gotBody["tenantId"])
	assert.Equal(t, "Medium", gotBody["severity"])
	assert.Equal(t, "Login", gotBody["action"])
}

func TestGetAudits(t *testing.T) {
	mux := http.NewServeMux()
	var gotQuery string
	mux.HandleFunc("/audits", func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data":  []map[string]any{{"action": "Login"}},
			"total": 1,
		})
	})
	c := newClient(t, mux)

	res, err := c.GetAudits(context.Background(), GetAuditsParams{
		TenantID: "t-1", Filter: "Login", Offset: 0, Count: 50,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, res.Total)
	assert.Len(t, res.Data, 1)
	assert.Contains(t, gotQuery, "count=50")
	assert.Contains(t, gotQuery, "filter=Login")
}

func TestSetAuditsMetadataForcesEntityName(t *testing.T) {
	mux := http.NewServeMux()
	var gotBody map[string]any
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	c := newClient(t, mux)

	_, err := c.SetAuditsMetadata(context.Background(), map[string]any{"entityName": "ignored", "foo": "bar"})
	require.NoError(t, err)
	assert.Equal(t, "audits", gotBody["entityName"])
	assert.Equal(t, "bar", gotBody["foo"])
}
