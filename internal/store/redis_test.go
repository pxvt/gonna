package store_test

import (
	"context"
	"os"
	"testing"
	"time"

	"gonna/internal/store"
)

func exercise(t *testing.T, s store.Store) {
	ctx := context.Background()
	k := "test:" + time.Now().Format("150405.000000000")
	if ok, err := s.SetNX(ctx, k, "1", time.Second); !ok || err != nil {
		t.Fatal("first SetNX", ok, err)
	}
	if ok, err := s.SetNX(ctx, k, "2", time.Second); ok || err != nil {
		t.Fatal("second SetNX", ok, err)
	}
	if v, ok, err := s.Get(ctx, k); v != "1" || !ok || err != nil {
		t.Fatal("Get", v, ok, err)
	}
	if err := s.Set(ctx, k, "a\r\nb", 0); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := s.Get(ctx, k); v != "a\r\nb" {
		t.Fatalf("binary safety: %q", v)
	}
	s.Del(ctx, k)
	if _, ok, err := s.Get(ctx, k); ok || err != nil {
		t.Fatal("Del", ok, err)
	}
	if n, err := s.Incr(ctx, k+":n"); n != 1 || err != nil {
		t.Fatal("Incr", n, err)
	}
	for i, want := range []bool{true, true, false} {
		if ok, err := s.Take(ctx, k+":b", 2, 0.01); ok != want || err != nil {
			t.Fatal("Take", i, ok, err)
		}
	}
	s.Del(ctx, k+":n")
}

func TestMemory(t *testing.T) { exercise(t, store.NewMemory()) }

func TestRedis(t *testing.T) {
	url := os.Getenv("TEST_REDIS_URL")
	if url == "" {
		t.Skip("set TEST_REDIS_URL to run")
	}
	s, err := store.NewRedis(url)
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, s)
}
