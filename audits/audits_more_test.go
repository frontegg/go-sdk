package audits

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetAuditsStats(t *testing.T) {
	mux := http.NewServeMux()
	var gotTenant, gotQuery string
	mux.HandleFunc("/audits/stats", func(w http.ResponseWriter, r *http.Request) {
		gotTenant = r.Header.Get("frontegg-tenant-id")
		gotQuery = r.URL.RawQuery
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 7})
	})
	c := newClient(t, mux)

	stats, err := c.GetAuditsStats(context.Background(), "t-1", map[string]string{"severity": "High"})
	require.NoError(t, err)
	assert.EqualValues(t, 7, stats["count"])
	assert.Equal(t, "t-1", gotTenant)
	assert.Contains(t, gotQuery, "severity=High")
}

func TestGetAuditsMetadata(t *testing.T) {
	mux := http.NewServeMux()
	var gotQuery string
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_ = json.NewEncoder(w).Encode(map[string]any{"entityName": "audits"})
	})
	c := newClient(t, mux)

	meta, err := c.GetAuditsMetadata(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "audits", meta["entityName"])
	assert.Contains(t, gotQuery, "entityName=audits")
}

func TestSendAuditServerError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/audits", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	c := newClient(t, mux)

	err := c.SendAudit(context.Background(), SendAuditParams{TenantID: "t", Severity: SeverityInfo})
	assert.Error(t, err)
}

func TestGetAuditsWithSortingAndFilters(t *testing.T) {
	mux := http.NewServeMux()
	var gotQuery string
	mux.HandleFunc("/audits", func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}, "total": 0})
	})
	c := newClient(t, mux)

	_, err := c.GetAudits(context.Background(), GetAuditsParams{
		TenantID: "t-1", SortBy: "createdAt", SortDirection: "desc", Offset: 10, Count: 25,
		Filters: map[string]string{"action": "Login"},
	})
	require.NoError(t, err)
	assert.Contains(t, gotQuery, "sortBy=createdAt")
	assert.Contains(t, gotQuery, "sortDirection=desc")
	assert.Contains(t, gotQuery, "offset=10")
	assert.Contains(t, gotQuery, "action=Login")
}
