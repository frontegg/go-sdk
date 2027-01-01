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

const jwksPath = "/resources/configurations/v1/.well-known/jwks.json"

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
	c.publicKeys = newPublicKeyStore(c.fetchPublicKeys)
	for _, o := range opts {
		o(c)
	}
	c.publicKeys.log = c.log
	if c.creds.ClientID == "" {
		c.creds.ClientID = os.Getenv("FRONTEGG_CLIENT_ID")
	}
	if c.creds.APIKey == "" {
		c.creds.APIKey = os.Getenv("FRONTEGG_API_KEY")
	}
	return c
}

// GetPublicKey returns the vendor's first JWT public key, fetching and caching
// the keys on first use.
func (c *Client) GetPublicKey(ctx context.Context) (string, error) {
	snapshot, err := c.publicKeys.get(ctx)
	if err != nil {
		return "", err
	}
	return snapshot.keys[0].pem, nil
}

// ValidateToken validates a token of the given header type and returns the
// decoded entity. For JWTHeader tokens a leading "Bearer " prefix is stripped.
func (c *Client) ValidateToken(ctx context.Context, token string, opts *ValidateTokenOptions, headerType AuthHeaderType) (*Entity, error) {
	formatted, snapshot, err := c.extractCredentials(ctx, token, headerType)
	if err != nil {
		return nil, err
	}

	resolver, err := c.resolverFor(ctx, headerType)
	if err != nil {
		return nil, err
	}
	return c.validateWithKeyRefresh(ctx, formatted, snapshot, func(key string) (*Entity, error) {
		return resolver.validateToken(ctx, formatted, key, opts)
	})
}

// ValidateIdentityOnToken tries every resolver in order (authorization, then
// access token) and returns the first successful result, mirroring the Node
// validateIdentityOnToken.
func (c *Client) ValidateIdentityOnToken(ctx context.Context, token string, opts *ValidateTokenOptions) (*Entity, error) {
	formatted, snapshot, err := c.extractCredentials(ctx, token, JWTHeader)
	if err != nil {
		return nil, err
	}

	access, err := c.ensureAccessResolver(ctx)
	if err != nil {
		return nil, err
	}
	resolvers := []tokenResolver{c.authResolver, access}

	return c.validateWithKeyRefresh(ctx, formatted, snapshot, func(key string) (*Entity, error) {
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

// validateWithKeyRefresh retries validation once with refreshed keys when the
// signature does not match any cached one.
func (c *Client) validateWithKeyRefresh(ctx context.Context, token string, snapshot *keySnapshot, validate func(key string) (*Entity, error)) (*Entity, error) {
	entity, err := validateWithAnyKey(token, snapshot, validate)
	if !errors.Is(err, errInvalidSignature) {
		return entity, err
	}

	refreshed := c.publicKeys.refresh(ctx, snapshot)
	if refreshed == snapshot {
		return nil, err
	}
	return validateWithAnyKey(token, refreshed, validate)
}

func validateWithAnyKey(token string, snapshot *keySnapshot, validate func(key string) (*Entity, error)) (*Entity, error) {
	for _, key := range selectPublicKeys(snapshot.keys, token) {
		entity, err := validate(key.pem)
		if !errors.Is(err, errInvalidSignature) {
			return entity, err
		}
	}
	return nil, newInvalidSignature()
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

func (c *Client) extractCredentials(ctx context.Context, token string, headerType AuthHeaderType) (string, *keySnapshot, error) {
	if headerType == JWTHeader {
		token = strings.TrimPrefix(token, "Bearer ")
	}
	snapshot, err := c.publicKeys.get(ctx)
	if err != nil {
		c.log.Error("failed to get public keys", "error", err)
		return "", nil, newFailedToAuthenticate()
	}
	return token, snapshot, nil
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

func (c *Client) fetchPublicKeys(ctx context.Context) ([]publicKey, error) {
	api, err := c.ensureAPIClient(ctx)
	if err != nil {
		return nil, err
	}

	c.log.Info("going to get identity service public keys")
	resp, err := api.Get(ctx, c.cfg.IdentityService+jwksPath, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("public keys request failed with status %d", resp.StatusCode)
	}
	var keySet jsonWebKeySet
	if err := resp.JSON(&keySet); err != nil {
		return nil, err
	}

	c.log.Info("got identity service public keys")
	return keySet.publicKeys(c.log)
}
