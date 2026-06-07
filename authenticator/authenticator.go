// Package authenticator maintains a backend-to-backend (M2M) session with
// Frontegg, mirroring the Node SDK's FronteggAuthenticator. It fetches a vendor
// access token, refreshes it before expiry, and is safe for concurrent use.
package authenticator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/internal/logger"
	"github.com/frontegg/go-sdk/internal/retry"
)

// ErrAuthentication is returned when the SDK fails to authenticate with Frontegg.
var ErrAuthentication = errors.New("failed to authenticate with Frontegg")

const (
	defaultNumberOfTries = 3
	// refreshFraction schedules the next refresh at 80% of the token's lifetime,
	// matching the Node SDK.
	refreshFraction = 0.8
)

// Authenticator holds a vendor access token and keeps it fresh.
type Authenticator struct {
	cfg        config.Config
	httpClient *http.Client
	log        logger.Logger

	mu           sync.RWMutex
	clientID     string
	apiKey       string
	accessToken  string
	expiry       time.Time
	timer        *time.Timer
	shuttingDown bool
}

// Option configures an Authenticator.
type Option func(*Authenticator)

// WithHTTPClient sets the HTTP client used for authentication requests.
func WithHTTPClient(c *http.Client) Option {
	return func(a *Authenticator) {
		if c != nil {
			a.httpClient = c
		}
	}
}

// WithConfig overrides the resolved service configuration.
func WithConfig(cfg config.Config) Option {
	return func(a *Authenticator) { a.cfg = cfg }
}

// WithLogger sets the logger.
func WithLogger(l logger.Logger) Option {
	return func(a *Authenticator) {
		if l != nil {
			a.log = l
		}
	}
}

// New returns an Authenticator. Call Init to perform the first authentication.
func New(opts ...Option) *Authenticator {
	a := &Authenticator{
		cfg:        config.Load(),
		httpClient: http.DefaultClient,
		log:        logger.Default(),
	}
	for _, o := range opts {
		o(a)
	}
	return a
}

// Init authenticates with Frontegg using the given credentials, retrying on
// failure. The number of attempts can be overridden with the
// FRONTEGG_AUTHENTICATOR_NUMBER_OF_TRIES environment variable.
func (a *Authenticator) Init(ctx context.Context, clientID, apiKey string) error {
	a.mu.Lock()
	a.clientID = clientID
	a.apiKey = apiKey
	a.mu.Unlock()

	tries := defaultNumberOfTries
	if v := os.Getenv("FRONTEGG_AUTHENTICATOR_NUMBER_OF_TRIES"); v != "" {
		if n, err := strconv.Atoi(v); err != nil {
			a.log.Error("got invalid value for FRONTEGG_AUTHENTICATOR_NUMBER_OF_TRIES")
		} else {
			tries = n
		}
	}

	return retry.Do(ctx, retry.Options{
		NumberOfTries:     tries,
		SecondsDelayRange: retry.DelayRange{Min: 0.5, Max: 5},
	}, func() error {
		return a.authenticate(ctx, false)
	})
}

// AccessToken returns the current access token (possibly empty).
func (a *Authenticator) AccessToken() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.accessToken
}

// ValidateAuthentication refreshes the token if it is missing or expired.
func (a *Authenticator) ValidateAuthentication(ctx context.Context) error {
	a.mu.RLock()
	needsRefresh := a.accessToken == "" || a.expiry.IsZero() || !time.Now().Before(a.expiry)
	a.mu.RUnlock()

	if needsRefresh {
		a.log.Info("authentication token needs refresh - going to refresh it")
		return a.RefreshAuthentication(ctx)
	}
	return nil
}

// RefreshAuthentication forces a re-authentication.
func (a *Authenticator) RefreshAuthentication(ctx context.Context) error {
	return a.authenticate(ctx, true)
}

// Shutdown stops the background refresh timer.
func (a *Authenticator) Shutdown(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.shuttingDown = true
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	return nil
}

type authResponse struct {
	Token     string  `json:"token"`
	ExpiresIn float64 `json:"expiresIn"`
}

func (a *Authenticator) authenticate(ctx context.Context, force bool) error {
	a.mu.RLock()
	hasToken := a.accessToken != ""
	clientID, apiKey := a.clientID, a.apiKey
	a.mu.RUnlock()

	if hasToken && !force {
		return nil
	}

	a.log.Info("posting authentication request")

	body, err := json.Marshal(map[string]string{"clientId": clientID, "secret": apiKey})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuthentication, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.AuthenticationService, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		a.clearToken()
		a.log.Error("Failed to authenticate with Frontegg")
		return ErrAuthentication
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		a.clearToken()
		a.log.Error("Failed to authenticate with Frontegg", "status", resp.StatusCode)
		return ErrAuthentication
	}

	var parsed authResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		a.clearToken()
		a.log.Error("Failed to parse authentication response", "error", err)
		return ErrAuthentication
	}

	a.log.Info("authenticated with frontegg")

	nextRefresh := time.Duration(parsed.ExpiresIn * float64(time.Second) * refreshFraction)

	a.mu.Lock()
	a.accessToken = parsed.Token
	a.expiry = time.Now().Add(nextRefresh)
	if !a.shuttingDown {
		if a.timer != nil {
			a.timer.Stop()
		}
		a.timer = time.AfterFunc(nextRefresh, func() {
			if err := a.RefreshAuthentication(context.Background()); err != nil {
				a.log.Error("background token refresh failed", "error", err)
			}
		})
	}
	a.mu.Unlock()

	return nil
}

func (a *Authenticator) clearToken() {
	a.mu.Lock()
	a.accessToken = ""
	a.expiry = time.Time{}
	a.mu.Unlock()
}
