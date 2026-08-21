package scan

import (
    "context"
    "golang.org/x/time/rate"
)

type RateLimiter struct {
    limiter *rate.Limiter
}

// NewRateLimiter returns a limiter that allows `rate` tokens per second.
// If rate <= 0, returns a no-op limiter.
func NewRateLimiter(ratePerSec int) *RateLimiter {
    if ratePerSec <= 0 {
        return &RateLimiter{limiter: rate.NewLimiter(rate.Inf, 0)}
    }
    return &RateLimiter{limiter: rate.NewLimiter(rate.Limit(ratePerSec), 1)}
}

// Wait blocks until a token is available or context is cancelled.
func (r *RateLimiter) Wait(ctx context.Context) error {
    return r.limiter.Wait(ctx)
}
