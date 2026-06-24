package hostedlogin

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodeExchangeServerError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"bad code"}})
	})
	c, _ := setup(t, mux)

	_, err := c.CodeExchange(context.Background(), "bad", "", "verifier")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bad code")
}

func TestBaseURLIsCached(t *testing.T) {
	mux := http.NewServeMux()
	var calls int32
	mux.HandleFunc("/vendors/base-url", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]string{"baseURL": "https://acme.frontegg.com"})
	})
	c, _ := setup(t, mux)

	_, err := c.RequestAuthorize(context.Background(), "")
	require.NoError(t, err)
	_, err = c.RequestAuthorize(context.Background(), "")
	require.NoError(t, err)

	assert.Equal(t, int32(1), atomic.LoadInt32(&calls), "base url should be fetched once and cached")
}

func TestDecodeAccessTokenInvalid(t *testing.T) {
	_, err := decodeAccessToken("not-a-jwt")
	assert.Error(t, err)
}
