package scan

import (
	"context"
	"testing"
	"time"
)

func TestRateLimiterUnlimited(t *testing.T) {
	limiter := NewRateLimiter(0)
	ctx := context.Background()

	start := time.Now()
	for i := 0; i < 10; i++ {
		if err := limiter.Wait(ctx); err != nil {
			t.Fatalf("unexpected limiter error: %v", err)
		}
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Errorf("unlimited rate limiter should not cause delay")
	}
}

func TestRateLimiterContextCancel(t *testing.T) {
	limiter := NewRateLimiter(1) // 1 token per sec
	ctx, cancel := context.WithCancel(context.Background())

	// Consume initial token
	_ = limiter.Wait(ctx)

	// Cancel context and wait again
	cancel()
	err := limiter.Wait(ctx)
	if err == nil {
		t.Errorf("expected error on cancelled context, got nil")
	}
}
