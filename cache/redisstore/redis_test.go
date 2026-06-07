package redisstore

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/cache"
)

func newStore[T any](t *testing.T) (*Store[T], *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return New[T](rdb), mr
}

type entity struct {
	Roles []string `json:"roles"`
}

func TestSetGet(t *testing.T) {
	s, _ := newStore[entity](t)
	require.NoError(t, s.Set(context.Background(), "k", entity{Roles: []string{"admin"}}, nil))

	got, ok, err := s.Get(context.Background(), "k")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, []string{"admin"}, got.Roles)
}

func TestGetMiss(t *testing.T) {
	s, _ := newStore[entity](t)
	_, ok, err := s.Get(context.Background(), "absent")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestTTLExpiry(t *testing.T) {
	s, mr := newStore[string](t)
	require.NoError(t, s.Set(context.Background(), "k", "v", &cache.SetOptions{ExpiresInSeconds: 10}))

	_, ok, _ := s.Get(context.Background(), "k")
	assert.True(t, ok)

	mr.FastForward(11 * time.Second)
	_, ok, _ = s.Get(context.Background(), "k")
	assert.False(t, ok)
}

func TestDel(t *testing.T) {
	s, _ := newStore[string](t)
	require.NoError(t, s.Set(context.Background(), "a", "1", nil))
	require.NoError(t, s.Del(context.Background(), "a"))
	_, ok, _ := s.Get(context.Background(), "a")
	assert.False(t, ok)
}

// compile-time assertion that Store satisfies cache.Cache.
var _ cache.Cache[string] = (*Store[string])(nil)
