package retry

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestBackoffFixedWhenMaxLEMin(t *testing.T) {
	// max <= min returns exactly min seconds
	d := backoff(DelayRange{Min: 2, Max: 1})
	assert.Equal(t, 2*time.Second, d)

	d = backoff(DelayRange{Min: 0, Max: 0})
	assert.Equal(t, time.Duration(0), d)
}

func TestBackoffWithinRange(t *testing.T) {
	for i := 0; i < 50; i++ {
		d := backoff(DelayRange{Min: 1, Max: 3})
		assert.GreaterOrEqual(t, d, 1*time.Second)
		assert.LessOrEqual(t, d, 3*time.Second)
	}
}

func TestDoZeroTriesTreatedAsOne(t *testing.T) {
	calls := 0
	_ = Do(t.Context(), Options{NumberOfTries: 0}, func() error {
		calls++
		return nil
	})
	assert.Equal(t, 1, calls)
}
