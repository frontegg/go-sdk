// Package redisstore is a Redis-backed cache.Cache implementation built on
// go-redis. It is in its own package so that only consumers who need Redis pull
// in the go-redis dependency. It replaces the Node SDK's separate redis and
// ioredis managers with a single backend.
package redisstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/frontegg/go-sdk/cache"
)

// Store is a generic Redis-backed cache. Values are JSON-encoded.
type Store[T any] struct {
	rdb redis.UniversalClient
}

// New returns a Store backed by the given go-redis client.
func New[T any](rdb redis.UniversalClient) *Store[T] {
	return &Store[T]{rdb: rdb}
}

// Set stores data under key with the optional TTL.
func (s *Store[T]) Set(ctx context.Context, key string, data T, opts *cache.SetOptions) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var ttl time.Duration
	if opts != nil && opts.ExpiresInSeconds > 0 {
		ttl = time.Duration(opts.ExpiresInSeconds) * time.Second
	}
	return s.rdb.Set(ctx, key, raw, ttl).Err()
}

// Get returns the value and true, or the zero value and false on a miss.
func (s *Store[T]) Get(ctx context.Context, key string) (T, bool, error) {
	var zero T
	raw, err := s.rdb.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return zero, false, nil
		}
		return zero, false, err
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return zero, false, err
	}
	return v, true, nil
}

// Del removes the given keys.
func (s *Store[T]) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	return s.rdb.Del(ctx, keys...).Err()
}
