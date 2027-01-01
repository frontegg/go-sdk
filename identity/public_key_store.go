package identity

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/frontegg/go-sdk/internal/logger"
)

const (
	keysLifetime        = 5 * time.Minute
	refreshCooldown     = 30 * time.Second
	initialFailureDelay = time.Second
	maxFailureDelay     = 30 * time.Second
	keyFetchTimeout     = 30 * time.Second
)

var (
	errPublicKeysBackoff  = errors.New("public keys are unavailable, waiting before the next fetch")
	errPublicKeysMissing  = errors.New("public keys are missing from the response")
	errMalformedPublicKey = errors.New("public key is malformed")
)

// keySnapshot is the result of one successful fetch.
type keySnapshot struct {
	keys      []publicKey
	expiresAt time.Time
}

// publicKeyStore caches the last good public keys and limits how often they are fetched.
type publicKeyStore struct {
	fetch func(context.Context) ([]publicKey, error)
	now   func() time.Time
	log   logger.Logger

	mu           sync.Mutex
	snapshot     *keySnapshot
	pinned       bool
	nextFetchAt  time.Time
	failureDelay time.Duration
	pending      *keyFetch
}

type keyFetch struct {
	done chan struct{}
	err  error
}

func newPublicKeyStore(fetch func(context.Context) ([]publicKey, error)) *publicKeyStore {
	return &publicKeyStore{fetch: fetch, now: time.Now, log: logger.Default()}
}

// pin sets a caller-provided key that is never fetched or refreshed.
func (s *publicKeyStore) pin(pem string) {
	s.snapshot = &keySnapshot{keys: []publicKey{{pem: pem}}}
	s.pinned = true
}

// get returns expired keys while new ones are loaded in the background.
func (s *publicKeyStore) get(ctx context.Context) (*keySnapshot, error) {
	s.mu.Lock()
	if s.snapshot != nil {
		defer s.mu.Unlock()
		if !s.pinned && !s.now().Before(s.snapshot.expiresAt) {
			s.startFetchLocked(ctx)
		}
		return s.snapshot, nil
	}
	pending := s.startFetchLocked(ctx)
	s.mu.Unlock()

	if pending == nil {
		return nil, errPublicKeysBackoff
	}
	if err := pending.wait(ctx); err != nil {
		return nil, err
	}
	return s.current(), nil
}

// refresh returns the last good keys when new ones cannot be fetched or are not due yet.
func (s *publicKeyStore) refresh(ctx context.Context, rejected *keySnapshot) *keySnapshot {
	s.mu.Lock()
	if s.pinned || s.snapshot != rejected {
		defer s.mu.Unlock()
		return s.snapshot
	}
	pending := s.startFetchLocked(ctx)
	s.mu.Unlock()

	if pending != nil {
		_ = pending.wait(ctx)
	}
	return s.current()
}

func (s *publicKeyStore) current() *keySnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot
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

	keys, err := s.fetch(ctx)
	if err != nil {
		s.log.Error("failed to fetch public keys", "error", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.snapshot = &keySnapshot{keys: keys, expiresAt: s.now().Add(keysLifetime)}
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
