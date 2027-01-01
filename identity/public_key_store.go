package identity

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"
)

const (
	refreshCooldown     = 30 * time.Second
	initialFailureDelay = time.Second
	maxFailureDelay     = 30 * time.Second
	keyFetchTimeout     = 30 * time.Second
)

var (
	errPublicKeyBackoff = errors.New("public key is unavailable, waiting before the next fetch")
	errPublicKeyMissing = errors.New("public key is missing from the response")
)

// publicKeyStore caches the last good public key and limits how often it is fetched.
type publicKeyStore struct {
	fetch func(context.Context) (string, error)
	now   func() time.Time

	mu           sync.Mutex
	key          string
	pinned       bool
	nextFetchAt  time.Time
	failureDelay time.Duration
	pending      *keyFetch
}

type keyFetch struct {
	done chan struct{}
	err  error
}

func newPublicKeyStore(fetch func(context.Context) (string, error)) *publicKeyStore {
	return &publicKeyStore{fetch: fetch, now: time.Now}
}

// pin sets a caller-provided key that is never fetched or refreshed.
func (s *publicKeyStore) pin(key string) {
	s.key = key
	s.pinned = true
}

func (s *publicKeyStore) get(ctx context.Context) (string, error) {
	s.mu.Lock()
	if s.pinned || s.key != "" {
		defer s.mu.Unlock()
		return s.key, nil
	}
	pending := s.startFetchLocked(ctx)
	s.mu.Unlock()

	if pending == nil {
		return "", errPublicKeyBackoff
	}
	if err := pending.wait(ctx); err != nil {
		return "", err
	}
	return s.current(), nil
}

// refresh returns the last good key when a new one cannot be fetched or is not due yet.
func (s *publicKeyStore) refresh(ctx context.Context, rejectedKey string) (string, error) {
	s.mu.Lock()
	if s.pinned || s.key != rejectedKey {
		defer s.mu.Unlock()
		return s.key, nil
	}
	pending := s.startFetchLocked(ctx)
	s.mu.Unlock()

	if pending == nil {
		return rejectedKey, nil
	}
	err := pending.wait(ctx)
	return s.current(), err
}

func (s *publicKeyStore) current() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.key
}

// startFetchLocked joins the running fetch or starts one, and returns nil during backoff.
func (s *publicKeyStore) startFetchLocked(ctx context.Context) *keyFetch {
	if s.pending != nil {
		return s.pending
	}
	if s.now().Before(s.nextFetchAt) {
		return nil
	}

	s.pending = &keyFetch{done: make(chan struct{})}
	go s.run(context.WithoutCancel(ctx), s.pending)
	return s.pending
}

func (s *publicKeyStore) run(ctx context.Context, current *keyFetch) {
	ctx, cancel := context.WithTimeout(ctx, keyFetchTimeout)
	defer cancel()

	key, err := s.fetch(ctx)
	if err == nil && key == "" {
		err = errPublicKeyMissing
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.key = key
		s.failureDelay = 0
		s.nextFetchAt = s.now().Add(refreshCooldown)
	} else {
		s.failureDelay = min(max(s.failureDelay*2, initialFailureDelay), maxFailureDelay)
		s.nextFetchAt = s.now().Add(withJitter(s.failureDelay))
	}
	current.err = err
	s.pending = nil
	close(current.done)
}

func (f *keyFetch) wait(ctx context.Context) error {
	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func withJitter(delay time.Duration) time.Duration {
	return delay/2 + rand.N(delay/2+1)
}
