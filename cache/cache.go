// Package cache provides the access-token cache abstraction used by the SDK,
// mirroring the Node SDK's src/cache module. The Node SDK ships local, redis and
// ioredis managers; the Go SDK provides an in-memory backend (default) and a
// go-redis backend, behind a single open interface so callers can plug in their
// own.
package cache

import "context"

// SetOptions controls how an entry is stored.
type SetOptions struct {
	// ExpiresInSeconds is the TTL. Zero means no expiry.
	ExpiresInSeconds int
}

// Cache is a generic key/value store with optional per-entry TTL.
type Cache[T any] interface {
	// Set stores data under key. opts may be nil.
	Set(ctx context.Context, key string, data T, opts *SetOptions) error
	// Get returns the stored value and true, or the zero value and false if the
	// key is absent or expired.
	Get(ctx context.Context, key string) (T, bool, error)
	// Del removes the given keys. Absent keys are ignored.
	Del(ctx context.Context, keys ...string) error
}
