package httpclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/authenticator"
	"github.com/frontegg/go-sdk/config"
)

// authedAgainst spins up an auth server and an API server, returning a Client
// pointed at the API server with a valid token.
func authedAgainst(t *testing.T, api http.HandlerFunc, opts ...Option) *Client {
	t.Helper()
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok-abc", "expiresIn": 3600})
	}))
	t.Cleanup(authSrv.Close)

	apiSrv := httptest.NewServer(api)
	t.Cleanup(apiSrv.Close)

	auth := authenticator.New(
		authenticator.WithConfig(config.Config{AuthenticationService: authSrv.URL}),
		authenticator.WithHTTPClient(authSrv.Client()),
	)
	require.NoError(t, auth.Init(context.Background(), "cid", "key"))
	t.Cleanup(func() { _ = auth.Shutdown(context.Background()) })

	allOpts := append([]Option{WithBaseURL(apiSrv.URL), WithHTTPClient(apiSrv.Client())}, opts...)
	return New(auth, allOpts...)
}

func TestGetInjectsAccessToken(t *testing.T) {
	var gotToken string
	c := authedAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("x-access-token")
		_ = json.NewEncoder(w).Encode(map[string]string{"hello": "world"})
	})

	resp, err := c.Get(context.Background(), "/things", nil)
	require.NoError(t, err)
	assert.Equal(t, "tok-abc", gotToken)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var body map[string]string
	require.NoError(t, resp.JSON(&body))
	assert.Equal(t, "world", body["hello"])
}

func TestPostSendsJSONBody(t *testing.T) {
	var gotBody map[string]any
	c := authedAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusCreated)
	})

	resp, err := c.Post(context.Background(), "/users", map[string]string{"email": "a@b.com"}, nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "a@b.com", gotBody["email"])
}

func TestCustomHeadersForwarded(t *testing.T) {
	var gotTenant string
	c := authedAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		gotTenant = r.Header.Get("frontegg-tenant-id")
	})
	_, err := c.Get(context.Background(), "/x", map[string]string{"frontegg-tenant-id": "t-1"})
	require.NoError(t, err)
	assert.Equal(t, "t-1", gotTenant)
}

func TestVendorHostRewrite(t *testing.T) {
	c := New(nil) // only exercising url()
	c.baseURL = "https://api.frontegg.com"
	got := c.url("/path", map[string]string{vendorHostHeader: "acme"})
	assert.Equal(t, "https://acme.frontegg.com/path", got)

	got = c.url("/path", nil)
	assert.Equal(t, "https://api.frontegg.com/path", got)
}
