package backendclient

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Breaker wraps a Backend with a timeout and a circuit breaker.
// Opens after Threshold consecutive failures, rests for Cooldown, then lets one trial through.
type Breaker struct {
	Next      Backend
	Timeout   time.Duration
	Threshold int
	Cooldown  time.Duration

	mu       sync.Mutex
	failures int
	openedAt time.Time
	trial    bool
}

func (b *Breaker) State() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.openedAt.IsZero():
		return "CLOSED"
	case time.Since(b.openedAt) >= b.Cooldown:
		return "HALF_OPEN"
	}
	return "OPEN"
}

func (b *Breaker) do(ctx context.Context, fn func(context.Context) error) error {
	b.mu.Lock()
	trial := false
	if !b.openedAt.IsZero() {
		if time.Since(b.openedAt) < b.Cooldown || b.trial {
			b.mu.Unlock()
			return ErrCircuitOpen
		}
		b.trial, trial = true, true
	}
	b.mu.Unlock()

	// A client hanging up must not count against the Back-end.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), b.Timeout)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- fn(cctx) }()
	var err error
	select {
	case err = <-done:
	case <-cctx.Done():
		err = cctx.Err()
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if trial {
		b.trial = false
	}
	if err == nil || errors.Is(err, ErrNotFound) {
		b.failures, b.openedAt = 0, time.Time{}
		return err
	}
	b.failures++
	if trial || b.failures >= b.Threshold {
		b.openedAt = time.Now()
	}
	return errors.Join(ErrUnavailable, err)
}

func wrap[T any](b *Breaker, ctx context.Context, fn func(context.Context) (T, error)) (T, error) {
	ch := make(chan T, 1)
	var zero T
	err := b.do(ctx, func(c context.Context) error {
		v, err := fn(c)
		ch <- v
		return err
	})
	if err != nil {
		return zero, err
	}
	return <-ch, nil
}

func (b *Breaker) List(ctx context.Context, c Call, typ string) ([]Row, error) {
	return wrap(b, ctx, func(x context.Context) ([]Row, error) { return b.Next.List(x, c, typ) })
}
func (b *Breaker) Get(ctx context.Context, c Call, typ, id string) (Row, error) {
	return wrap(b, ctx, func(x context.Context) (Row, error) { return b.Next.Get(x, c, typ, id) })
}
func (b *Breaker) Create(ctx context.Context, c Call, typ string, d Row) (Row, error) {
	return wrap(b, ctx, func(x context.Context) (Row, error) { return b.Next.Create(x, c, typ, d) })
}
func (b *Breaker) Update(ctx context.Context, c Call, typ, id string, d Row) (Row, error) {
	return wrap(b, ctx, func(x context.Context) (Row, error) { return b.Next.Update(x, c, typ, id, d) })
}
func (b *Breaker) Delete(ctx context.Context, c Call, typ, id string) (Row, error) {
	return wrap(b, ctx, func(x context.Context) (Row, error) { return b.Next.Delete(x, c, typ, id) })
}
func (b *Breaker) Transition(ctx context.Context, c Call, typ, id, action string) (Row, error) {
	return wrap(b, ctx, func(x context.Context) (Row, error) { return b.Next.Transition(x, c, typ, id, action) })
}

// Health is skipped while the circuit is open.
func (b *Breaker) Health(ctx context.Context) error {
	if b.State() == "OPEN" {
		return ErrCircuitOpen
	}
	return b.do(ctx, b.Next.Health)
}
