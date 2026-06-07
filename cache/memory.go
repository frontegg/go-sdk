package cache

import (
	"context"
	"sync"
	"time"
)

// Memory is a goroutine-safe in-memory Cache with lazy TTL expiration.
// It is the default access-token cache and mirrors the Node SDK's
// LocalCacheManager (node-cache).
type Memory[T any] struct {
	mu    sync.RWMutex
	items map[string]entry[T]
	now   func() time.Time // injectable clock for tests
}

type entry[T any] struct {
	value     T
	expiresAt time.Time // zero means never expires
}

// NewMemory returns an empty in-memory cache.
func NewMemory[T any]() *Memory[T] {
	return &Memory[T]{
		items: make(map[string]entry[T]),
		now:   time.Now,
	}
}

func (m *Memory[T]) Set(_ context.Context, key string, data T, opts *SetOptions) error {
	e := entry[T]{value: data}
	if opts != nil && opts.ExpiresInSeconds > 0 {
		e.expiresAt = m.now().Add(time.Duration(opts.ExpiresInSeconds) * time.Second)
	}
	m.mu.Lock()
	m.items[key] = e
	m.mu.Unlock()
	return nil
}

func (m *Memory[T]) Get(_ context.Context, key string) (T, bool, error) {
	m.mu.RLock()
	e, ok := m.items[key]
	m.mu.RUnlock()

	var zero T
	if !ok {
		return zero, false, nil
	}
	if !e.expiresAt.IsZero() && !m.now().Before(e.expiresAt) {
		// expired: drop it lazily
		m.mu.Lock()
		if cur, still := m.items[key]; still && cur.expiresAt == e.expiresAt {
			delete(m.items, key)
		}
		m.mu.Unlock()
		return zero, false, nil
	}
	return e.value, true, nil
}

func (m *Memory[T]) Del(_ context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	m.mu.Lock()
	for _, k := range keys {
		delete(m.items, k)
	}
	m.mu.Unlock()
	return nil
}
