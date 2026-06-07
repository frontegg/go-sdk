// Package frontegg is the entry point to the Frontegg Go SDK. It mirrors the
// Node SDK's @frontegg/client: a backend client for the Frontegg platform with
// authentication, JWT/access-token validation, entitlements, audits, events and
// hosted login.
//
// The Client struct is the idiomatic entry point — construct it once with your
// vendor credentials and use its factory methods to build sub-clients. A
// package-level default (Init/DefaultIdentity/WithAuthentication) is also
// provided so the HTTP middleware can be used with zero wiring, mirroring the
// Node SDK's global FronteggContext convenience.
package frontegg

import (
	"net/http"

	"github.com/frontegg/go-sdk/audits"
	"github.com/frontegg/go-sdk/authenticator"
	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/entitlements"
	"github.com/frontegg/go-sdk/events"
	"github.com/frontegg/go-sdk/hostedlogin"
	"github.com/frontegg/go-sdk/httpclient"
	"github.com/frontegg/go-sdk/identity"
	"github.com/frontegg/go-sdk/internal/logger"
	"github.com/frontegg/go-sdk/middleware"
)

// Credentials are the vendor client ID and API key.
type Credentials = identity.Credentials

// Client is the SDK entry point. It holds shared configuration and builds
// sub-clients on demand.
type Client struct {
	creds   identity.Credentials
	cfg     config.Config
	httpRaw *http.Client
	log     logger.Logger
}

// Option configures a Client.
type Option func(*Client)

// WithConfig overrides the resolved service configuration.
func WithConfig(cfg config.Config) Option { return func(c *Client) { c.cfg = cfg } }

// WithHTTPClient sets the underlying *http.Client for all sub-clients.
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

// New returns a Client for the given credentials.
func New(creds Credentials, opts ...Option) *Client {
	c := &Client{
		creds:   creds,
		cfg:     config.Load(),
		httpRaw: http.DefaultClient,
		log:     logger.Default(),
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Identity returns an IdentityClient.
func (c *Client) Identity() *identity.Client {
	return identity.New(c.creds,
		identity.WithConfig(c.cfg),
		identity.WithHTTPClient(c.httpRaw),
		identity.WithLogger(c.log),
	)
}

// NewAuthenticator returns an initialised authenticator.
func (c *Client) NewAuthenticator() *authenticator.Authenticator {
	return authenticator.New(
		authenticator.WithConfig(c.cfg),
		authenticator.WithHTTPClient(c.httpRaw),
		authenticator.WithLogger(c.log),
	)
}

// HTTPClient returns an authenticated REST client backed by the given authenticator.
func (c *Client) HTTPClient(auth *authenticator.Authenticator, opts ...httpclient.Option) *httpclient.Client {
	base := append([]httpclient.Option{httpclient.WithHTTPClient(c.httpRaw)}, opts...)
	return httpclient.New(auth, base...)
}

// Audits returns an audits client (call Init on it to authenticate).
func (c *Client) Audits() *audits.Client {
	return audits.New(audits.WithConfig(c.cfg), audits.WithHTTPClient(c.httpRaw))
}

// Events returns an events client backed by the given authenticator.
func (c *Client) Events(auth *authenticator.Authenticator) *events.Client {
	return events.New(auth, events.WithConfig(c.cfg), events.WithHTTPClient(c.httpRaw))
}

// HostedLogin returns a hosted-login client for the given redirect URI.
func (c *Client) HostedLogin(redirectURI string) *hostedlogin.Client {
	return hostedlogin.New(redirectURI, c.creds, hostedlogin.WithConfig(c.cfg), hostedlogin.WithHTTPClient(c.httpRaw))
}

// Entitlements returns an entitlements client (call Start on it to begin loading).
func (c *Client) Entitlements(opts ...entitlements.Option) *entitlements.Client {
	base := append([]entitlements.Option{
		entitlements.WithConfig(c.cfg),
		entitlements.WithHTTPClient(c.httpRaw),
		entitlements.WithLogger(c.log),
	}, opts...)
	return entitlements.New(c.creds, base...)
}

// --- package-level default (middleware convenience) ---

var defaultIdentity *identity.Client

// Init configures the package-level default identity client used by
// WithAuthentication, mirroring the Node SDK's FronteggContext.init.
func Init(creds Credentials, opts ...Option) {
	defaultIdentity = New(creds, opts...).Identity()
}

// DefaultIdentity returns the package-level identity client set by Init (nil if
// Init was not called).
func DefaultIdentity() *identity.Client { return defaultIdentity }

// WithAuthentication returns net/http middleware using the package-level default
// identity client. Call Init first.
func WithAuthentication(opts middleware.Options) func(http.Handler) http.Handler {
	return middleware.WithAuthentication(defaultIdentity, opts)
}
