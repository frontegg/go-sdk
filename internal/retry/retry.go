// Package retry implements retry-with-jitter, mirroring the Node SDK's
// src/utils retry helper.
package retry

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/frontegg/go-sdk/internal/logger"
)

// DelayRange bounds the random backoff between attempts, in seconds.
type DelayRange struct {
	Min float64
	Max float64
}

// Options configures Do.
type Options struct {
	// NumberOfTries is the total number of attempts (not additional retries).
	NumberOfTries int
	// SecondsDelayRange is the inclusive range a random backoff is drawn from.
	SecondsDelayRange DelayRange
}

// Do runs fn, retrying on error up to opts.NumberOfTries attempts with a random
// delay drawn from opts.SecondsDelayRange between attempts. It returns the last
// error if all attempts fail, or ctx.Err() if the context is cancelled while
// waiting. A NumberOfTries < 1 is treated as 1.
func Do(ctx context.Context, opts Options, fn func() error) error {
	tries := opts.NumberOfTries
	if tries < 1 {
		tries = 1
	}

	var err error
	for attempt := 1; attempt <= tries; attempt++ {
		if err = fn(); err == nil {
			return nil
		}

		remaining := tries - attempt
		logger.Default().Debug("retry: attempt failed", "remaining", remaining)
		if remaining == 0 {
			return err
		}

		d := backoff(opts.SecondsDelayRange)
		logger.Default().Debug("retry: backing off", "seconds", d.Seconds())

		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

func backoff(r DelayRange) time.Duration {
	if r.Max <= r.Min {
		return time.Duration(r.Min * float64(time.Second))
	}
	secs := r.Min + rand.Float64()*(r.Max-r.Min)
	return time.Duration(secs * float64(time.Second))
}
