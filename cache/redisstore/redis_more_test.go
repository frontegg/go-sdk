package redisstore

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/cache"
)

func TestOperationsErrorWhenServerDown(t *testing.T) {
	mr, err := miniredis.Run()
	require.NoError(t, err)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	s := New[string](rdb)

	mr.Close() // take the server down

	assert.Error(t, s.Set(context.Background(), "k", "v", nil))
	_, _, getErr := s.Get(context.Background(), "k")
	assert.Error(t, getErr)
	assert.Error(t, s.Del(context.Background(), "k"))
}

func TestSetWithTTLOption(t *testing.T) {
	s, mr := newStore[string](t)
	require.NoError(t, s.Set(context.Background(), "k", "v", &cache.SetOptions{ExpiresInSeconds: 60}))
	ttl := mr.TTL("k")
	assert.Greater(t, ttl.Seconds(), 0.0)
}

func TestGetUnmarshalError(t *testing.T) {
	s, mr := newStore[entity](t)
	// store a raw non-JSON value directly, then read it as entity
	require.NoError(t, mr.Set("bad", "not-json"))
	_, _, err := s.Get(context.Background(), "bad")
	assert.Error(t, err)
}

func TestDelNoKeysNoError(t *testing.T) {
	s, _ := newStore[string](t)
	assert.NoError(t, s.Del(context.Background()))
}
