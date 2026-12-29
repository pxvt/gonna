// Package observability keeps passive counters; reading them never calls the chain or Back-end.
package observability

import (
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

var buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type Metrics struct {
	Requests, Allowed, Denied, RateLimited, Shed atomic.Int64
	ChainUp                                      atomic.Bool

	mu       sync.Mutex
	hist     []int64
	sum      float64
	count    int64
	window   []float64 // last samples, for p95
	next     int
	sessions map[string]time.Time
}

func New() *Metrics {
	m := &Metrics{hist: make([]int64, len(buckets)), sessions: map[string]time.Time{}}
	m.ChainUp.Store(true)
	return m
}

func (m *Metrics) Observe(d time.Duration) {
	m.Requests.Add(1)
	s := d.Seconds()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, b := range buckets {
		if s <= b {
			m.hist[i]++
		}
	}
	m.sum += s
	m.count++
	if len(m.window) < 1024 {
		m.window = append(m.window, s)
		return
	}
	m.window[m.next] = s
	m.next = (m.next + 1) % len(m.window)
}

func (m *Metrics) P95() float64 {
	m.mu.Lock()
	w := slices.Clone(m.window)
	m.mu.Unlock()
	if len(w) == 0 {
		return 0
	}
	slices.Sort(w)
	return w[(len(w)*95-1)/100] * 1000
}

func (m *Metrics) Session(sid string, expires time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if expires.IsZero() {
		delete(m.sessions, sid)
		return
	}
	m.sessions[sid] = expires
}

func (m *Metrics) Sessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k, exp := range m.sessions {
		if now.After(exp) {
			delete(m.sessions, k)
		}
	}
	return len(m.sessions)
}

// WritePrometheus emits the text exposition format.
func (m *Metrics) WritePrometheus(w io.Writer, queueDepth int, lag time.Duration, breaker string) {
	const p = "trustchain_host_"
	one := func(name, typ string, v any) { fmt.Fprintf(w, "# TYPE %s%s %s\n%s%s %v\n", p, name, typ, p, name, v) }
	fmt.Fprintf(w, "# TYPE %srequests_total counter\n", p)
	fmt.Fprintf(w, "%srequests_total{decision=\"allow\"} %d\n", p, m.Allowed.Load())
	fmt.Fprintf(w, "%srequests_total{decision=\"deny\"} %d\n", p, m.Denied.Load())
	one("rate_limited_total", "counter", m.RateLimited.Load())
	one("load_shed_total", "counter", m.Shed.Load())
	one("sessions_active", "gauge", m.Sessions())
	one("evidence_queue_depth", "gauge", queueDepth)
	one("anchor_lag_seconds", "gauge", lag.Seconds())
	up := 0
	if m.ChainUp.Load() {
		up = 1
	}
	one("chain_up", "gauge", up)
	one("backend_breaker_state", "gauge", map[string]int{"CLOSED": 0, "HALF_OPEN": 1, "OPEN": 2}[breaker])
	m.mu.Lock()
	defer m.mu.Unlock()
	fmt.Fprintf(w, "# TYPE %srequest_duration_seconds histogram\n", p)
	for i, b := range buckets {
		fmt.Fprintf(w, "%srequest_duration_seconds_bucket{le=\"%g\"} %d\n", p, b, m.hist[i])
	}
	fmt.Fprintf(w, "%srequest_duration_seconds_bucket{le=\"+Inf\"} %d\n", p, m.count)
	fmt.Fprintf(w, "%srequest_duration_seconds_sum %g\n%srequest_duration_seconds_count %d\n", p, m.sum, p, m.count)
}
