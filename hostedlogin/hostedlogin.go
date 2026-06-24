// Package hostedlogin provides the Frontegg hosted-login client, mirroring the
// Node SDK's HostedLoginClient (OAuth authorize URL + code exchange).
package hostedlogin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sync"

	"github.com/golang-jwt/jwt/v5"

	"github.com/frontegg/go-sdk/authenticator"
	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/httpclient"
	"github.com/frontegg/go-sdk/identity"
)

// AuthorizationRequest is the result of RequestAuthorize. The caller redirects
// the user to URL, and must persist CodeVerifier (e.g. in the user's session,
// keyed by State) to pass back to CodeExchange — PKCE requires the same verifier
// at both ends of the flow.
type AuthorizationRequest struct {
	URL          string
	State        string
	CodeVerifier string
}

// CodeExchangeResponse holds the result of exchanging an authorization code.
type CodeExchangeResponse struct {
	User         *identity.Entity
	AccessToken  string
	RefreshToken string
}

// Client is the hosted-login client.
type Client struct {
	redirectURI string
	creds       identity.Credentials
	cfg         config.Config
	httpRaw     *http.Client

	mu        sync.Mutex
	baseURL   string
	auth      *authenticator.Authenticator
	apiClient *httpclient.Client
	basicAuth string
}

// Option configures a Client.
type Option func(*Client)

// WithConfig overrides the resolved service configuration.
func WithConfig(cfg config.Config) Option { return func(c *Client) { c.cfg = cfg } }

// WithHTTPClient sets the underlying *http.Client.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.httpRaw = h
		}
	}
}

// New returns a hosted-login client. redirectURI is where Frontegg redirects the
// user after authentication. Credentials fall back to the FRONTEGG_CLIENT_ID /
// FRONTEGG_API_KEY environment variables when empty.
func New(redirectURI string, creds identity.Credentials, opts ...Option) *Client {
	c := &Client{
		redirectURI: redirectURI,
		creds:       creds,
		cfg:         config.Load(),
		httpRaw:     http.DefaultClient,
	}
	for _, o := range opts {
		o(c)
	}
	if c.creds.ClientID == "" {
		c.creds.ClientID = os.Getenv("FRONTEGG_CLIENT_ID")
	}
	if c.creds.APIKey == "" {
		c.creds.APIKey = os.Getenv("FRONTEGG_API_KEY")
	}
	return c
}

// RequestAuthorize builds the URL the user should be redirected to in order to
// authenticate with Frontegg, using PKCE (required by OAuth 2.1). state, if
// non-empty, is echoed back on the code-exchange response. The returned
// CodeVerifier must be persisted by the caller and passed to CodeExchange.
func (c *Client) RequestAuthorize(ctx context.Context, state string) (*AuthorizationRequest, error) {
	base, err := c.getBaseURL(ctx)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}

	verifier, challenge, err := generatePKCE()
	if err != nil {
		return nil, err
	}

	u.Path = "/oauth/authorize"
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.creds.ClientID)
	// Space-delimited scopes per OAuth; url.Values encodes the spaces as "+".
	q.Set("scope", "openid email profile")
	q.Set("redirect_uri", c.redirectURI)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()

	return &AuthorizationRequest{
		URL:          u.String(),
		State:        state,
		CodeVerifier: verifier,
	}, nil
}

// CodeExchange verifies the one-time code and exchanges it for the user profile
// and tokens. codeVerifier must be the value returned by RequestAuthorize for
// this flow (PKCE).
func (c *Client) CodeExchange(ctx context.Context, code, state, codeVerifier string) (*CodeExchangeResponse, error) {
	api, err := c.ensureAPIClient(ctx)
	if err != nil {
		return nil, err
	}

	resp, err := api.Post(ctx, c.cfg.OAuthService+"/token", map[string]string{
		"grant_type":    "authorization_code",
		"code":          code,
		"redirect_uri":  c.redirectURI,
		"state":         state,
		"code_verifier": codeVerifier,
	}, map[string]string{
		"Authorization": c.authorizationHeader(),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to exchange code: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var body struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(resp.Body, &body)
		return nil, fmt.Errorf("[%d] %v", resp.StatusCode, body.Errors)
	}

	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := resp.JSON(&tokens); err != nil {
		return nil, err
	}

	user, err := decodeAccessToken(tokens.AccessToken)
	if err != nil {
		return nil, err
	}
	return &CodeExchangeResponse{
		User:         user,
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
	}, nil
}

func (c *Client) authorizationHeader() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.basicAuth == "" {
		raw := base64.StdEncoding.EncodeToString([]byte(c.creds.ClientID + ":" + c.creds.APIKey))
		c.basicAuth = "Basic " + raw
	}
	return c.basicAuth
}

func (c *Client) getBaseURL(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.baseURL != "" {
		b := c.baseURL
		c.mu.Unlock()
		return b, nil
	}
	c.mu.Unlock()

	api, err := c.ensureAPIClient(ctx)
	if err != nil {
		return "", err
	}
	resp, err := api.Get(ctx, c.cfg.VendorsService+"/base-url", nil)
	if err != nil {
		return "", err
	}
	var body struct {
		BaseURL string `json:"baseURL"`
	}
	if err := resp.JSON(&body); err != nil {
		return "", err
	}

	c.mu.Lock()
	c.baseURL = body.BaseURL
	c.mu.Unlock()
	return body.BaseURL, nil
}

func (c *Client) ensureAPIClient(ctx context.Context) (*httpclient.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.apiClient != nil {
		return c.apiClient, nil
	}
	auth := authenticator.New(
		authenticator.WithConfig(c.cfg),
		authenticator.WithHTTPClient(c.httpRaw),
	)
	if err := auth.Init(ctx, c.creds.ClientID, c.creds.APIKey); err != nil {
		return nil, err
	}
	c.auth = auth
	c.apiClient = httpclient.New(auth, httpclient.WithHTTPClient(c.httpRaw))
	return c.apiClient, nil
}

// generatePKCE creates a PKCE code_verifier (43-char base64url) and its S256
// code_challenge, per RFC 7636.
func generatePKCE() (verifier, challenge string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

// decodeAccessToken decodes (without verifying) the access token into an Entity.
func decodeAccessToken(token string) (*identity.Entity, error) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	var e identity.Entity
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	return &e, nil
}
