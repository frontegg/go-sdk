package cache

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemorySetGet(t *testing.T) {
	c := NewMemory[string]()
	require.NoError(t, c.Set(context.Background(), "k", "v", nil))

	got, ok, err := c.Get(context.Background(), "k")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "v", got)
}

func TestMemoryMissReturnsZero(t *testing.T) {
	c := NewMemory[int]()
	got, ok, err := c.Get(context.Background(), "absent")
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, 0, got)
}

func TestMemoryTTLExpires(t *testing.T) {
	c := NewMemory[string]()
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }

	require.NoError(t, c.Set(context.Background(), "k", "v", &SetOptions{ExpiresInSeconds: 10}))

	got, ok, _ := c.Get(context.Background(), "k")
	assert.True(t, ok)
	assert.Equal(t, "v", got)

	now = now.Add(11 * time.Second)
	_, ok, _ = c.Get(context.Background(), "k")
	assert.False(t, ok)
}

func TestMemoryDel(t *testing.T) {
	c := NewMemory[string]()
	require.NoError(t, c.Set(context.Background(), "a", "1", nil))
	require.NoError(t, c.Set(context.Background(), "b", "2", nil))

	require.NoError(t, c.Del(context.Background(), "a"))
	_, ok, _ := c.Get(context.Background(), "a")
	assert.False(t, ok)
	_, ok, _ = c.Get(context.Background(), "b")
	assert.True(t, ok)

	require.NoError(t, c.Del(context.Background())) // no keys is a no-op
}
