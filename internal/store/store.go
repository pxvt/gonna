// Package store holds shared state (nonces, sessions, rate limits, policy state).
// Memory is for one Host; Redis is shared by Host 1 and Host 2.
package store

import (
	"context"
	"strconv"
	"sync"
	"time"
)

type Store interface {
	Get(ctx context.Context, key string) (string, bool, error)
	Set(ctx context.Context, key, val string, ttl time.Duration) error // ttl 0 = no expiry
	SetNX(ctx context.Context, key, val string, ttl time.Duration) (bool, error)
	Del(ctx context.Context, key string) error
	Incr(ctx context.Context, key string) (int64, error)
	// Take removes one token from a bucket of size burst refilled at perSec.
	Take(ctx context.Context, key string, burst, perSec float64) (bool, error)
}

type entry struct {
	val string
	exp time.Time
}

// Bucket is a token bucket; the zero value starts full.
type Bucket struct {
	Tokens float64
	Last   time.Time
}

func (b *Bucket) Take(now time.Time, burst, perSec float64) bool {
	if b.Last.IsZero() {
		b.Tokens = burst
	} else {
		b.Tokens = min(burst, b.Tokens+now.Sub(b.Last).Seconds()*perSec)
	}
	b.Last = now
	if b.Tokens < 1 {
		return false
	}
	b.Tokens--
	return true
}

type Memory struct {
	mu      sync.Mutex
	data    map[string]entry
	buckets map[string]*Bucket
	writes  int
	Now     func() time.Time
}

func NewMemory() *Memory {
	return &Memory{data: map[string]entry{}, buckets: map[string]*Bucket{}, Now: time.Now}
}

func (m *Memory) get(key string) (entry, bool) {
	e, ok := m.data[key]
	if ok && !e.exp.IsZero() && !m.Now().Before(e.exp) {
		delete(m.data, key)
		return entry{}, false
	}
	return e, ok
}

func (m *Memory) put(key, val string, ttl time.Duration) {
	e := entry{val: val}
	if ttl > 0 {
		e.exp = m.Now().Add(ttl)
	}
	m.data[key] = e
	if m.writes++; m.writes%1000 == 0 { // periodic sweep of expired keys and idle buckets
		now := m.Now()
		for k, v := range m.data {
			if !v.exp.IsZero() && !now.Before(v.exp) {
				delete(m.data, k)
			}
		}
		for k, b := range m.buckets {
			if now.Sub(b.Last) > 10*time.Minute {
				delete(m.buckets, k)
			}
		}
	}
}

func (m *Memory) Get(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.get(key)
	return e.val, ok, nil
}

func (m *Memory) Set(_ context.Context, key, val string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.put(key, val, ttl)
	return nil
}

func (m *Memory) SetNX(_ context.Context, key, val string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.get(key); ok {
		return false, nil
	}
	m.put(key, val, ttl)
	return true, nil
}

func (m *Memory) Del(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

func (m *Memory) Incr(_ context.Context, key string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, _ := m.get(key)
	n, _ := strconv.ParseInt(e.val, 10, 64)
	m.put(key, strconv.FormatInt(n+1, 10), 0)
	return n + 1, nil
}

func (m *Memory) Take(_ context.Context, key string, burst, perSec float64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.buckets[key]
	if b == nil {
		b = &Bucket{}
		m.buckets[key] = b
	}
	return b.Take(m.Now(), burst, perSec), nil
}
