package hostedlogin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/identity"
)

func makeToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims(claims))
	s, err := tok.SignedString([]byte("dummy"))
	require.NoError(t, err)
	return s
}

func setup(t *testing.T, mux *http.ServeMux) (*Client, *httptest.Server) {
	t.Helper()
	mux.HandleFunc("/auth/vendor", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expiresIn": 3600})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Config{
		AuthenticationService: srv.URL + "/auth/vendor",
		VendorsService:        srv.URL + "/vendors",
		OAuthService:          srv.URL + "/oauth",
	}
	c := New("https://app.acme.com/callback", identity.Credentials{ClientID: "cid", APIKey: "key"},
		WithConfig(cfg), WithHTTPClient(srv.Client()))
	return c, srv
}

func TestRequestAuthorize(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/vendors/base-url", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"baseURL": "https://acme.frontegg.com"})
	})
	c, _ := setup(t, mux)

	got, err := c.RequestAuthorize(context.Background(), "xyz")
	require.NoError(t, err)
	u, err := url.Parse(got.URL)
	require.NoError(t, err)
	assert.Equal(t, "acme.frontegg.com", u.Host)
	assert.Equal(t, "/oauth/authorize", u.Path)
	assert.Equal(t, "code", u.Query().Get("response_type"))
	assert.Equal(t, "cid", u.Query().Get("client_id"))
	assert.Equal(t, "https://app.acme.com/callback", u.Query().Get("redirect_uri"))
	assert.Equal(t, "xyz", u.Query().Get("state"))
	// space-delimited scopes (decoded from "+")
	assert.Equal(t, "openid email profile", u.Query().Get("scope"))
	// PKCE: challenge present, method S256, verifier returned to caller
	assert.Equal(t, "S256", u.Query().Get("code_challenge_method"))
	assert.NotEmpty(t, u.Query().Get("code_challenge"))
	assert.NotEmpty(t, got.CodeVerifier)
	assert.Equal(t, "xyz", got.State)
}

func TestCodeExchange(t *testing.T) {
	mux := http.NewServeMux()
	var gotAuth string
	var gotBody map[string]string
	accessToken := "" // set after token creation
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token":  accessToken,
			"refresh_token": "refresh-1",
		})
	})
	c, _ := setup(t, mux)
	accessToken = makeToken(t, map[string]any{"sub": "user-1", "tenantId": "t-1", "type": "userToken", "email": "u@acme.com"})

	res, err := c.CodeExchange(context.Background(), "the-code", "xyz", "the-verifier")
	require.NoError(t, err)
	assert.Equal(t, "refresh-1", res.RefreshToken)
	assert.Equal(t, accessToken, res.AccessToken)
	require.NotNil(t, res.User)
	assert.Equal(t, "user-1", res.User.Sub)
	assert.Equal(t, "u@acme.com", res.User.Email)

	// Basic auth header base64(cid:key)
	assert.Equal(t, "Basic Y2lkOmtleQ==", gotAuth)
	assert.Equal(t, "the-code", gotBody["code"])
	assert.Equal(t, "authorization_code", gotBody["grant_type"])
	assert.Equal(t, "the-verifier", gotBody["code_verifier"])
}
