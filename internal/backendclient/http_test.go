package backendclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("X-Host-Key") != "k" || r.Header.Get("Authorization") != "Bearer jwt":
			w.WriteHeader(401)
		case r.URL.Path == "/v1/order":
			w.Write([]byte(`{"rows":[{"id":"PO-1"}]}`))
		case r.URL.Path == "/v1/order/PO-9":
			w.WriteHeader(404)
		default:
			http.Redirect(w, r, "http://elsewhere.invalid/", http.StatusFound)
		}
	}))
	defer srv.Close()
	if _, err := NewHTTP(srv.URL, "k", false); err == nil {
		t.Fatal("plain http accepted for online mode")
	}
	b, err := NewHTTP(srv.URL+"/", "k", true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, c := context.Background(), Call{Token: "jwt"}
	if rows, err := b.List(ctx, c, "order"); err != nil || len(rows) != 1 {
		t.Fatalf("list: %v %v", rows, err)
	}
	if _, err := b.Get(ctx, c, "order", "PO-9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("404: %v", err)
	}
	if _, err := b.Get(ctx, c, "order", "PO-1"); err == nil {
		t.Fatal("redirect followed")
	}
	if _, err := b.List(ctx, Call{Token: "bad"}, "order"); err == nil {
		t.Fatal("401 accepted")
	}
}
