// Command mockbackend is a reference implementation of docs/BACKEND-API.md on in-memory data.
// It stands in for bdatlogistics in tests and demos.
package main

import (
	"crypto/ecdsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"gonna/internal/backendclient"
	"gonna/internal/token"
)

var types = map[string]bool{"shipment": true, "order": true, "inventory": true, "vehicle": true, "supplier": true}

func loadKeys(paths string) ([]*ecdsa.PublicKey, error) {
	var keys []*ecdsa.PublicKey
	for _, p := range strings.Split(paths, ",") {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		b, _ := pem.Decode(raw)
		if b == nil {
			return nil, fmt.Errorf("%s: not PEM", p)
		}
		k, err := x509.ParsePKIXPublicKey(b.Bytes)
		if err != nil {
			return nil, err
		}
		ec, ok := k.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%s: not an EC public key", p)
		}
		keys = append(keys, ec)
	}
	return keys, nil
}

func main() {
	apiKey := os.Getenv("BACKEND_API_KEY")
	if apiKey == "" {
		log.Fatal("BACKEND_API_KEY is required")
	}
	// The Host may still be starting (Docker network): wait for its public key.
	var keys []*ecdsa.PublicKey
	var err error
	for i := 0; i < 60; i++ {
		if keys, err = loadKeys(os.Getenv("HOST_TOKEN_PUBKEY")); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		log.Fatal("HOST_TOKEN_PUBKEY: ", err)
	}
	data, err := backendclient.NewMemory()
	if err != nil {
		log.Fatal(err)
	}

	reply := func(w http.ResponseWriter, v any, err error) {
		switch {
		case errors.Is(err, backendclient.ErrNotFound):
			http.Error(w, "not found", http.StatusNotFound)
		case err != nil:
			http.Error(w, "error", http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	// guard: the caller must be a Host (shared key) acting for a user (JWT, verified offline).
	guard := func(fn func(http.ResponseWriter, *http.Request, backendclient.Call, string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Host-Key")), []byte(apiKey)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			for _, k := range keys {
				claims, _, err := token.VerifyWithKey(k, tok, time.Now())
				if err != nil {
					continue
				}
				typ := r.PathValue("type")
				if !types[typ] {
					http.Error(w, "unknown type", http.StatusNotFound)
					return
				}
				name, _ := url.PathUnescape(r.Header.Get("X-Actor-Name"))
				r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
				fn(w, r, backendclient.Call{Actor: claims.Sub, ActorName: name}, typ)
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
	}
	body := func(w http.ResponseWriter, r *http.Request) (backendclient.Row, bool) {
		var row backendclient.Row
		if json.NewDecoder(r.Body).Decode(&row) != nil || row == nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return nil, false
		}
		return row, true
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { reply(w, map[string]bool{"ok": true}, nil) })
	mux.HandleFunc("GET /v1/{type}", guard(func(w http.ResponseWriter, r *http.Request, c backendclient.Call, t string) {
		rows, err := data.List(r.Context(), c, t)
		reply(w, map[string]any{"rows": rows}, err)
	}))
	mux.HandleFunc("POST /v1/{type}", guard(func(w http.ResponseWriter, r *http.Request, c backendclient.Call, t string) {
		if in, ok := body(w, r); ok {
			row, err := data.Create(r.Context(), c, t, in)
			reply(w, row, err)
		}
	}))
	mux.HandleFunc("GET /v1/{type}/{id}", guard(func(w http.ResponseWriter, r *http.Request, c backendclient.Call, t string) {
		row, err := data.Get(r.Context(), c, t, r.PathValue("id"))
		reply(w, row, err)
	}))
	mux.HandleFunc("PATCH /v1/{type}/{id}", guard(func(w http.ResponseWriter, r *http.Request, c backendclient.Call, t string) {
		if in, ok := body(w, r); ok {
			row, err := data.Update(r.Context(), c, t, r.PathValue("id"), in)
			reply(w, row, err)
		}
	}))
	mux.HandleFunc("DELETE /v1/{type}/{id}", guard(func(w http.ResponseWriter, r *http.Request, c backendclient.Call, t string) {
		row, err := data.Delete(r.Context(), c, t, r.PathValue("id"))
		reply(w, row, err)
	}))
	mux.HandleFunc("POST /v1/{type}/{id}/{action}", guard(func(w http.ResponseWriter, r *http.Request, c backendclient.Call, t string) {
		action := r.PathValue("action")
		if action != "approve" && action != "dispatch" {
			http.Error(w, "unknown action", http.StatusNotFound)
			return
		}
		row, err := data.Transition(r.Context(), c, t, r.PathValue("id"), action)
		reply(w, row, err)
	}))

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("mock back-end on :%s", port)
	srv := &http.Server{Addr: ":" + port, Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second}
	if cert, key := os.Getenv("TLS_CERT"), os.Getenv("TLS_KEY"); cert != "" {
		log.Fatal(srv.ListenAndServeTLS(cert, key))
	}
	log.Fatal(srv.ListenAndServe())
}
