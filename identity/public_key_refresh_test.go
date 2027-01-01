package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/internal/logger"
)

type fakeClock struct{ offset atomic.Int64 }

func (c *fakeClock) now() time.Time {
	return time.Unix(1_000_000, 0).Add(time.Duration(c.offset.Load()))
}

func (c *fakeClock) advance(d time.Duration) { c.offset.Add(int64(d)) }

type keyEndpoint struct {
	keySet atomic.Value
	status atomic.Int64
	calls  atomic.Int64
	delay  time.Duration
}

func (e *keyEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/identity"+jwksPath {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "vendor-token", "expiresIn": 3600})
		return
	}
	e.calls.Add(1)
	time.Sleep(e.delay)
	w.WriteHeader(int(e.status.Load()))
	_ = json.NewEncoder(w).Encode(e.keySet.Load())
}

func newRefreshClient(t *testing.T, key string) (*Client, *keyEndpoint, *fakeClock) {
	t.Helper()
	endpoint := &keyEndpoint{delay: 5 * time.Millisecond}
	endpoint.keySet.Store(newKeySet(newJWK(t, key, "vendor")))
	endpoint.status.Store(http.StatusOK)
	srv := httptest.NewServer(endpoint)
	t.Cleanup(srv.Close)

	client := New(Credentials{ClientID: "client-id", APIKey: "api-key"},
		WithConfig(config.Config{AuthenticationService: srv.URL + "/auth", IdentityService: srv.URL + "/identity"}),
		WithHTTPClient(srv.Client()),
	)
	clock := &fakeClock{}
	client.publicKeys.now = clock.now
	return client, endpoint, clock
}

func userClaims() map[string]any {
	return map[string]any{"sub": "user-1", "type": "userToken", "exp": time.Now().Add(time.Hour).Unix()}
}

func validate(c *Client, token string) error {
	_, err := c.ValidateToken(context.Background(), token, nil, JWTHeader)
	return err
}

func validateConcurrently(c *Client, token string, count int) []error {
	errs := make([]error, count)
	var wg sync.WaitGroup
	for i := range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = validate(c, token)
		}()
	}
	wg.Wait()
	return errs
}

func TestKeyChangeIsPickedUpWithoutRestart(t *testing.T) {
	oldKey, oldPub := newKeyPair(t)
	newKey, newPub := newKeyPair(t)
	newToken := signToken(t, newKey, userClaims())

	validators := map[string]func(*Client) error{
		"ValidateToken": func(c *Client) error { return validate(c, newToken) },
		"ValidateIdentityOnToken": func(c *Client) error {
			_, err := c.ValidateIdentityOnToken(context.Background(), newToken, nil)
			return err
		},
	}
	for name, run := range validators {
		t.Run(name, func(t *testing.T) {
			client, endpoint, clock := newRefreshClient(t, oldPub)
			require.NoError(t, validate(client, signToken(t, oldKey, userClaims())))
			endpoint.keySet.Store(newKeySet(newJWK(t, newPub, "vendor")))
			clock.advance(refreshCooldown)

			assert.NoError(t, run(client))
			assert.EqualValues(t, 2, endpoint.calls.Load())
		})
	}
}

func TestBadSignaturesFetchOncePerCooldown(t *testing.T) {
	key, pub := newKeyPair(t)
	unknownKey, _ := newKeyPair(t)
	client, endpoint, clock := newRefreshClient(t, pub)
	badToken := signToken(t, unknownKey, userClaims())
	require.NoError(t, validate(client, signToken(t, key, userClaims())))

	validateConcurrently(client, badToken, 100)
	assert.EqualValues(t, 1, endpoint.calls.Load())

	clock.advance(refreshCooldown)
	for _, err := range validateConcurrently(client, badToken, 100) {
		assert.ErrorIs(t, err, ErrFailedToAuthenticate)
	}
	validateConcurrently(client, badToken, 100)
	assert.EqualValues(t, 2, endpoint.calls.Load())
}

func TestConcurrentRequestsShareFirstFetch(t *testing.T) {
	key, pub := newKeyPair(t)
	client, endpoint, _ := newRefreshClient(t, pub)

	for _, err := range validateConcurrently(client, signToken(t, key, userClaims()), 20) {
		assert.NoError(t, err)
	}
	assert.EqualValues(t, 1, endpoint.calls.Load())
}

func TestOtherFailuresDoNotRefresh(t *testing.T) {
	key, pub := newKeyPair(t)
	expiredClaims := userClaims()
	expiredClaims["exp"] = time.Now().Add(-time.Hour).Unix()
	wrongAlgorithm, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims(userClaims())).SignedString([]byte("secret"))
	require.NoError(t, err)

	tokens := map[string]string{
		"expired":         signToken(t, key, expiredClaims),
		"malformed":       "not-a-token",
		"wrong algorithm": wrongAlgorithm,
	}
	for name, token := range tokens {
		t.Run(name, func(t *testing.T) {
			client, endpoint, clock := newRefreshClient(t, pub)
			require.NoError(t, validate(client, signToken(t, key, userClaims())))
			clock.advance(refreshCooldown)

			assert.ErrorIs(t, validate(client, token), ErrFailedToAuthenticate)
			assert.EqualValues(t, 1, endpoint.calls.Load())
		})
	}
}

func TestFailedRefreshKeepsLastGoodKey(t *testing.T) {
	oldKey, oldPub := newKeyPair(t)
	newKey, newPub := newKeyPair(t)
	responses := map[string]struct {
		status int64
		keySet jsonWebKeySet
	}{
		"rate limited":       {http.StatusTooManyRequests, newKeySet(newJWK(t, newPub, "vendor"))},
		"server error":       {http.StatusInternalServerError, newKeySet(newJWK(t, newPub, "vendor"))},
		"empty key set":      {http.StatusOK, newKeySet()},
		"key without values": {http.StatusOK, newKeySet(jsonWebKey{ID: "vendor", Type: "RSA"})},
		"malformed key":      {http.StatusOK, newKeySet(jsonWebKey{ID: "vendor", Type: "RSA", Modulus: "%", Exponent: "AQAB"})},
	}
	for name, response := range responses {
		t.Run(name, func(t *testing.T) {
			client, endpoint, clock := newRefreshClient(t, oldPub)
			oldToken, newToken := signToken(t, oldKey, userClaims()), signToken(t, newKey, userClaims())
			require.NoError(t, validate(client, oldToken))
			clock.advance(refreshCooldown)
			endpoint.status.Store(response.status)
			endpoint.keySet.Store(response.keySet)

			assert.Error(t, validate(client, newToken))
			assert.Error(t, validate(client, newToken))
			assert.NoError(t, validate(client, oldToken))
			assert.EqualValues(t, 2, endpoint.calls.Load())

			endpoint.status.Store(http.StatusOK)
			endpoint.keySet.Store(newKeySet(newJWK(t, newPub, "vendor")))
			clock.advance(initialFailureDelay)
			assert.NoError(t, validate(client, newToken))
		})
	}
}

func TestFirstFetchFailuresBackOff(t *testing.T) {
	key, pub := newKeyPair(t)
	client, endpoint, clock := newRefreshClient(t, pub)
	endpoint.status.Store(http.StatusInternalServerError)
	token := signToken(t, key, userClaims())
	require.Error(t, validate(client, token))

	for attempt, seconds := range []int{1, 2, 4, 8, 16, 30, 30} {
		delay := time.Duration(seconds) * time.Second
		clock.advance(delay/2 - time.Millisecond)
		assert.Error(t, validate(client, token))
		assert.EqualValues(t, attempt+1, endpoint.calls.Load())

		clock.advance(delay/2 + time.Millisecond)
		assert.Error(t, validate(client, token))
		assert.EqualValues(t, attempt+2, endpoint.calls.Load())
	}

	endpoint.status.Store(http.StatusOK)
	clock.advance(maxFailureDelay)
	assert.NoError(t, validate(client, token))
}

func TestCancelledRequestDoesNotCancelSharedFetch(t *testing.T) {
	key, pub := newKeyPair(t)
	client, endpoint, _ := newRefreshClient(t, pub)
	endpoint.delay = 50 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	_, err := client.GetPublicKey(ctx)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NoError(t, validate(client, signToken(t, key, userClaims())))
	assert.EqualValues(t, 1, endpoint.calls.Load())
}

func TestPinnedKeyIsNeverRefreshed(t *testing.T) {
	_, pub := newKeyPair(t)
	unknownKey, _ := newKeyPair(t)
	client, endpoint, clock := newRefreshClient(t, pub)
	client.publicKeys.pin(pub)
	clock.advance(time.Hour)

	assert.ErrorIs(t, validate(client, signToken(t, unknownKey, userClaims())), ErrFailedToAuthenticate)
	assert.Zero(t, endpoint.calls.Load())
}

type errorCounter struct {
	logger.Logger
	errors atomic.Int64
}

func (l *errorCounter) Error(string, ...any) { l.errors.Add(1) }

func TestFailedRefreshIsLoggedOnce(t *testing.T) {
	key, pub := newKeyPair(t)
	unknownKey, _ := newKeyPair(t)
	client, endpoint, clock := newRefreshClient(t, pub)
	log := &errorCounter{Logger: logger.Default()}
	client.publicKeys.log = log
	client.log = log
	require.NoError(t, validate(client, signToken(t, key, userClaims())))
	endpoint.status.Store(http.StatusInternalServerError)
	clock.advance(refreshCooldown)

	validateConcurrently(client, signToken(t, unknownKey, userClaims()), 20)
	assert.EqualValues(t, 1, log.errors.Load())
}

func TestAnyPublishedKeyIsAccepted(t *testing.T) {
	_, oldPub := newKeyPair(t)
	newKey, newPub := newKeyPair(t)
	keyIDs := map[string]struct{ oldID, newID, tokenID string }{
		"same key ID":            {"vendor", "vendor", "vendor"},
		"different key IDs":      {"old", "vendor", "vendor"},
		"unknown key ID":         {"old", "new", "vendor"},
		"token without a key ID": {"old", "new", ""},
	}
	for name, ids := range keyIDs {
		t.Run(name, func(t *testing.T) {
			client, endpoint, _ := newRefreshClient(t, oldPub)
			endpoint.keySet.Store(newKeySet(newJWK(t, oldPub, ids.oldID), newJWK(t, newPub, ids.newID)))
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(userClaims()))
			if ids.tokenID != "" {
				token.Header["kid"] = ids.tokenID
			}
			signed, err := token.SignedString(newKey)
			require.NoError(t, err)

			assert.NoError(t, validate(client, signed))
			assert.EqualValues(t, 1, endpoint.calls.Load())
		})
	}
}

func TestKeysThatCannotVerifyRS256AreIgnored(t *testing.T) {
	key, pub := newKeyPair(t)
	client, endpoint, _ := newRefreshClient(t, pub)
	endpoint.keySet.Store(newKeySet(jsonWebKey{Type: "AKP"}, jsonWebKey{Type: "RSA", Use: "enc"}, newJWK(t, pub, "vendor")))

	assert.NoError(t, validate(client, signToken(t, key, userClaims())))
}

func TestValidKeysAreUsedWhenAnotherKeyIsMalformed(t *testing.T) {
	key, pub := newKeyPair(t)
	malformedKeys := map[string]jsonWebKey{
		"missing values":  {ID: "vendor", Type: "RSA"},
		"invalid modulus": {ID: "vendor", Type: "RSA", Modulus: "%", Exponent: "AQAB"},
		"short modulus":   {ID: "vendor", Type: "RSA", Modulus: "AQAB", Exponent: "AQAB"},
	}
	for name, malformedKey := range malformedKeys {
		t.Run(name, func(t *testing.T) {
			client, endpoint, _ := newRefreshClient(t, pub)
			endpoint.keySet.Store(newKeySet(malformedKey, newJWK(t, pub, "vendor")))

			assert.NoError(t, validate(client, signToken(t, key, userClaims())))
		})
	}
}

func TestRemovedKeyIsRejectedAfterTheKeysExpire(t *testing.T) {
	oldKey, oldPub := newKeyPair(t)
	_, newPub := newKeyPair(t)
	client, endpoint, clock := newRefreshClient(t, oldPub)
	oldToken := signToken(t, oldKey, userClaims())
	require.NoError(t, validate(client, oldToken))
	endpoint.keySet.Store(newKeySet(newJWK(t, newPub, "vendor")))

	clock.advance(keysLifetime - time.Nanosecond)
	require.NoError(t, validate(client, oldToken))
	assert.EqualValues(t, 1, endpoint.calls.Load())

	clock.advance(time.Nanosecond)
	require.NoError(t, validate(client, oldToken))
	assert.Eventually(t, func() bool { return validate(client, oldToken) != nil }, time.Second, time.Millisecond)
	assert.EqualValues(t, 2, endpoint.calls.Load())
}

func TestExpiredKeysAreKeptWhenReloadingFails(t *testing.T) {
	key, pub := newKeyPair(t)
	client, endpoint, clock := newRefreshClient(t, pub)
	token := signToken(t, key, userClaims())
	require.NoError(t, validate(client, token))
	endpoint.status.Store(http.StatusInternalServerError)
	clock.advance(keysLifetime)

	for _, err := range validateConcurrently(client, token, 20) {
		assert.NoError(t, err)
	}
	assert.Eventually(t, func() bool { return endpoint.calls.Load() == 2 }, time.Second, time.Millisecond)
	assert.NoError(t, validate(client, token))
}
