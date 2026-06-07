package entitlements

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/frontegg/go-sdk/authenticator"
	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/entitlements/apitypes"
	"github.com/frontegg/go-sdk/entitlements/engine"
	"github.com/frontegg/go-sdk/entitlements/storage"
	"github.com/frontegg/go-sdk/httpclient"
	"github.com/frontegg/go-sdk/identity"
	"github.com/frontegg/go-sdk/internal/logger"
	"github.com/frontegg/go-sdk/internal/retry"
)

// Options configures the client's refresh behaviour.
type Options struct {
	InitializationDelay time.Duration
	RefreshTimeout      time.Duration
	Retry               retry.Options
}

func defaultOptions() Options {
	return Options{
		InitializationDelay: 0,
		RefreshTimeout:      30 * time.Second,
		Retry:               retry.Options{NumberOfTries: 3, SecondsDelayRange: retry.DelayRange{Min: 0.5, Max: 5}},
	}
}

// Client maintains a local entitlements snapshot and refreshes it periodically.
type Client struct {
	creds    identity.Credentials
	cfg      config.Config
	httpRaw  *http.Client
	log      logger.Logger
	opts     Options
	identity *identity.Client

	http *httpclient.Client

	mu       sync.RWMutex
	snapshot *storage.Snapshot
	offset   int

	ready     chan struct{}
	readyErr  error
	readyOnce sync.Once
	done      chan struct{}
	closeOnce sync.Once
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

// WithLogger sets the logger.
func WithLogger(l logger.Logger) Option {
	return func(c *Client) {
		if l != nil {
			c.log = l
		}
	}
}

// WithOptions sets the refresh options.
func WithOptions(o Options) Option { return func(c *Client) { c.opts = o } }

// WithIdentityClient sets the identity client used by ForFronteggToken. If unset,
// one is built from the same credentials.
func WithIdentityClient(ic *identity.Client) Option { return func(c *Client) { c.identity = ic } }

// New returns an entitlements client. Call Start to begin loading snapshots.
func New(creds identity.Credentials, opts ...Option) *Client {
	c := &Client{
		creds:   creds,
		cfg:     config.Load(),
		httpRaw: http.DefaultClient,
		log:     logger.Default(),
		opts:    defaultOptions(),
		offset:  -1,
		ready:   make(chan struct{}),
		done:    make(chan struct{}),
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Start authenticates and launches the background snapshot refresher.
func (c *Client) Start(ctx context.Context) error {
	auth := authenticator.New(
		authenticator.WithConfig(c.cfg),
		authenticator.WithHTTPClient(c.httpRaw),
		authenticator.WithLogger(c.log),
	)
	if err := auth.Init(ctx, c.creds.ClientID, c.creds.APIKey); err != nil {
		return err
	}
	c.http = httpclient.New(auth, httpclient.WithBaseURL(c.cfg.EntitlementsService), httpclient.WithHTTPClient(c.httpRaw))

	if c.identity == nil {
		c.identity = identity.New(c.creds, identity.WithConfig(c.cfg), identity.WithHTTPClient(c.httpRaw), identity.WithLogger(c.log))
	}

	go c.refreshLoop()
	return nil
}

// Ready blocks until the first snapshot has been loaded, an error occurs, or the
// context is cancelled.
func (c *Client) Ready(ctx context.Context) error {
	select {
	case <-c.ready:
		return c.readyErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops the background refresher.
func (c *Client) Close() {
	c.closeOnce.Do(func() { close(c.done) })
}

// ForUser returns a UserScoped for an already-resolved entity.
func (c *Client) ForUser(entity *identity.Entity) *UserScoped {
	return newUserScoped(entity, c.currentSnapshot(), nil)
}

// ForFronteggToken validates a token and returns a UserScoped with prepared
// attributes derived from the token.
func (c *Client) ForFronteggToken(ctx context.Context, token string) (*UserScoped, error) {
	entity, err := c.identity.ValidateToken(ctx, token, nil, identity.JWTHeader)
	if err != nil {
		return nil, err
	}
	attrs := engine.PrepareAttributes(engine.Attributes{JWT: entityToMap(entity)})
	if uid := findUserID(entity); uid != "" {
		attrs["frontegg.userId"] = uid
	}
	return newUserScoped(entity, c.currentSnapshot(), attrs), nil
}

func (c *Client) currentSnapshot() *storage.Snapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.snapshot
}

func (c *Client) refreshLoop() {
	if c.opts.InitializationDelay > 0 {
		select {
		case <-time.After(c.opts.InitializationDelay):
		case <-c.done:
			return
		}
	}

	c.refreshOnce(context.Background())
	c.signalReady()

	ticker := time.NewTicker(c.opts.RefreshTimeout)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			c.refreshOnce(context.Background())
		}
	}
}

func (c *Client) refreshOnce(ctx context.Context) {
	err := retry.Do(ctx, c.opts.Retry, func() error {
		recent, err := c.haveRecentSnapshot(ctx)
		if err != nil {
			return err
		}
		if !recent {
			c.log.Debug("[entitlements] refreshing outdated snapshot", "offset", c.offset)
			return c.loadVendorEntitlements(ctx)
		}
		return nil
	})
	if err != nil {
		c.log.Error("[entitlements] snapshot refresh failed", "error", err)
		c.setReadyErr(err)
	}
}

func (c *Client) loadVendorEntitlements(ctx context.Context) error {
	resp, err := c.http.Get(ctx, "/api/v1/vendor-entitlements", nil)
	if err != nil {
		return err
	}
	var dto apitypes.GetDTO
	if err := resp.JSON(&dto); err != nil {
		return err
	}

	snap := storage.Build(dto, strconv.Itoa(dto.SnapshotOffset))

	c.mu.Lock()
	c.snapshot = snap
	c.offset = dto.SnapshotOffset
	c.mu.Unlock()
	return nil
}

func (c *Client) haveRecentSnapshot(ctx context.Context) (bool, error) {
	resp, err := c.http.Get(ctx, "/api/v1/vendor-entitlements-snapshot-offset", nil)
	if err != nil {
		return false, err
	}
	var dto apitypes.SnapshotOffsetDTO
	if err := resp.JSON(&dto); err != nil {
		return false, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return dto.SnapshotOffset == c.offset, nil
}

func (c *Client) signalReady() {
	c.readyOnce.Do(func() { close(c.ready) })
}

func (c *Client) setReadyErr(err error) {
	c.readyOnce.Do(func() {
		c.readyErr = err
		close(c.ready)
	})
}

func entityToMap(e *identity.Entity) map[string]any {
	raw, err := json.Marshal(e)
	if err != nil {
		return map[string]any{}
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return map[string]any{}
	}
	return m
}
