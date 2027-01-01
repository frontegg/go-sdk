package identity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/frontegg/go-sdk/authenticator"
	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/httpclient"
	"github.com/frontegg/go-sdk/internal/logger"
)

// Credentials are the vendor client ID and API key.
type Credentials struct {
	ClientID string
	APIKey   string
}

// Client validates Frontegg tokens. It is safe for concurrent use.
type Client struct {
	cfg     config.Config
	creds   Credentials
	httpRaw *http.Client
	log     logger.Logger

	authResolver *authorizationResolver
	publicKeys   *publicKeyStore

	mu             sync.Mutex
	apiClient      *httpclient.Client
	accessResolver *accessTokenResolver
}

// Option configures a Client.
type Option func(*Client)

// WithConfig overrides the resolved service configuration.
func WithConfig(cfg config.Config) Option { return func(c *Client) { c.cfg = cfg } }

// WithHTTPClient sets the underlying *http.Client used for all requests.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.httpRaw = h
		}
	}
}

// WithLogger sets the logger.
func WithLogger(l logger.Logger) Option {
	return func(c *Client) {
		if l != nil {
			c.log = l
		}
	}
}

// WithPublicKey injects a PEM public key, skipping the network fetch. The key is
// never refreshed. Useful for tests and offline validation.
func WithPublicKey(pem string) Option {
	return func(c *Client) {
		c.publicKeys.pin(pem)
	}
}

// New returns an IdentityClient for the given credentials. Credentials fall back
// to FRONTEGG_CLIENT_ID / FRONTEGG_API_KEY environment variables when empty.
func New(creds Credentials, opts ...Option) *Client {
	c := &Client{
		cfg:          config.Load(),
		creds:        creds,
		httpRaw:      http.DefaultClient,
		log:          logger.Default(),
		authResolver: &authorizationResolver{},
	}
	c.publicKeys = newPublicKeyStore(c.fetchPublicKey)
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

// GetPublicKey returns the vendor's JWT public key, fetching and caching it on
// first use.
func (c *Client) GetPublicKey(ctx context.Context) (string, error) {
	return c.publicKeys.get(ctx)
}

// ValidateToken validates a token of the given header type and returns the
// decoded entity. For JWTHeader tokens a leading "Bearer " prefix is stripped.
func (c *Client) ValidateToken(ctx context.Context, token string, opts *ValidateTokenOptions, headerType AuthHeaderType) (*Entity, error) {
	formatted, publicKey, err := c.extractCredentials(ctx, token, headerType)
	if err != nil {
		return nil, err
	}

	resolver, err := c.resolverFor(ctx, headerType)
	if err != nil {
		return nil, err
	}
	return c.validateWithKeyRefresh(ctx, publicKey, func(key string) (*Entity, error) {
		return resolver.validateToken(ctx, formatted, key, opts)
	})
}

// ValidateIdentityOnToken tries every resolver in order (authorization, then
// access token) and returns the first successful result, mirroring the Node
// validateIdentityOnToken.
func (c *Client) ValidateIdentityOnToken(ctx context.Context, token string, opts *ValidateTokenOptions) (*Entity, error) {
	formatted, publicKey, err := c.extractCredentials(ctx, token, JWTHeader)
	if err != nil {
		return nil, err
	}

	access, err := c.ensureAccessResolver(ctx)
	if err != nil {
		return nil, err
	}
	resolvers := []tokenResolver{c.authResolver, access}

	return c.validateWithKeyRefresh(ctx, publicKey, func(key string) (*Entity, error) {
		var lastErr error
		for _, r := range resolvers {
			entity, err := r.validateToken(ctx, formatted, key, opts)
			if err == nil {
				return entity, nil
			}
			lastErr = err
		}
		return nil, lastErr
	})
}

// validateWithKeyRefresh retries validation once with a refreshed key when the
// signature does not match the cached one.
func (c *Client) validateWithKeyRefresh(ctx context.Context, publicKey string, validate func(key string) (*Entity, error)) (*Entity, error) {
	entity, err := validate(publicKey)
	if !errors.Is(err, errInvalidSignature) {
		return entity, err
	}

	refreshedKey, refreshErr := c.publicKeys.refresh(ctx, publicKey)
	if refreshErr != nil {
		c.log.Error("failed to refresh public key, keeping the last good key", "error", refreshErr)
	}
	if refreshedKey == publicKey {
		return nil, err
	}
	return validate(refreshedKey)
}

func (c *Client) resolverFor(ctx context.Context, headerType AuthHeaderType) (tokenResolver, error) {
	if c.authResolver.shouldHandle(headerType) {
		return c.authResolver, nil
	}
	access, err := c.ensureAccessResolver(ctx)
	if err != nil {
		return nil, err
	}
	if access.shouldHandle(headerType) {
		return access, nil
	}
	return nil, newFailedToAuthenticate()
}

func (c *Client) extractCredentials(ctx context.Context, token string, headerType AuthHeaderType) (string, string, error) {
	if headerType == JWTHeader {
		token = strings.TrimPrefix(token, "Bearer ")
	}
	publicKey, err := c.GetPublicKey(ctx)
	if err != nil {
		c.log.Error("failed to get public key", "error", err)
		return "", "", newFailedToAuthenticate()
	}
	return token, publicKey, nil
}

// ensureAPIClient lazily builds the authenticated HTTP client and access-token
// resolver shared by public-key fetching and access-token validation.
func (c *Client) ensureAPIClient(ctx context.Context) (*httpclient.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.apiClient != nil {
		return c.apiClient, nil
	}

	auth := authenticator.New(
		authenticator.WithConfig(c.cfg),
		authenticator.WithHTTPClient(c.httpRaw),
		authenticator.WithLogger(c.log),
	)
	if err := auth.Init(ctx, c.creds.ClientID, c.creds.APIKey); err != nil {
		return nil, err
	}
	c.apiClient = httpclient.New(auth, httpclient.WithHTTPClient(c.httpRaw))
	c.accessResolver = newAccessTokenResolver(c.apiClient, c.cfg)
	return c.apiClient, nil
}

func (c *Client) ensureAccessResolver(ctx context.Context) (*accessTokenResolver, error) {
	if _, err := c.ensureAPIClient(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.accessResolver, nil
}

func (c *Client) fetchPublicKey(ctx context.Context) (string, error) {
	api, err := c.ensureAPIClient(ctx)
	if err != nil {
		return "", err
	}

	c.log.Info("going to get identity service configuration")
	resp, err := api.Get(ctx, c.cfg.IdentityService+"/resources/configurations/v1", nil)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("public key request failed with status %d", resp.StatusCode)
	}
	var body struct {
		PublicKey string `json:"publicKey"`
	}
	if err := resp.JSON(&body); err != nil {
		return "", err
	}

	c.log.Info("got identity service public key")
	return body.PublicKey, nil
}
