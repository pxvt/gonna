// Package gateway is the HTTP edge: CORS, the protection pipeline and the handlers.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gonna/internal/authn"
	"gonna/internal/backendclient"
	"gonna/internal/chainclient"
	"gonna/internal/evidence"
	"gonna/internal/observability"
	"gonna/internal/policy"
	"gonna/internal/store"
	"gonna/internal/token"
	policybundle "gonna/policy"
)

type Options struct {
	TokenTTL, SessionMax, CacheTTL, Skew time.Duration
	Origins                              []string
	Location                             *time.Location
	AllowHourOverride, HSTS              bool
	ChainMode                            string // shown on the monitor page
	UserBurst, UserRate                  float64
	LoginBurst, LoginRate                float64
	GlobalBurst, GlobalRate              float64
	MaxInFlight                          int
}

func Defaults() Options {
	return Options{TokenTTL: 5 * time.Minute, SessionMax: 30 * time.Minute, CacheTTL: 30 * time.Second,
		Skew: 30 * time.Second, Location: time.UTC, UserBurst: 30, UserRate: 15, LoginBurst: 10, LoginRate: 1,
		GlobalBurst: 200, GlobalRate: 100, MaxInFlight: 256}
}

type Server struct {
	opt     Options
	engine  *policy.Engine
	store   store.Store
	chain   chainclient.Chain
	backend *backendclient.Breaker
	ledger  *evidence.Ledger
	signer  *token.Signer
	metrics *observability.Metrics
	log     *slog.Logger
	users   []policy.Subject
	now     func() time.Time

	mu       sync.Mutex
	global   store.Bucket
	inflight chan struct{}
	revCache map[string]revEntry
}

type revEntry struct {
	revoked bool
	gen     string
	at      time.Time
}

type Deps struct {
	Engine  *policy.Engine
	Store   store.Store
	Chain   chainclient.Chain
	Backend *backendclient.Breaker
	Ledger  *evidence.Ledger
	Signer  *token.Signer
	Metrics *observability.Metrics
	Log     *slog.Logger
}

func New(opt Options, d Deps) (*Server, error) {
	users, err := authn.Directory()
	if err != nil {
		return nil, err
	}
	return &Server{opt: opt, engine: d.Engine, store: d.Store, chain: d.Chain, backend: d.Backend,
		ledger: d.Ledger, signer: d.Signer, metrics: d.Metrics, log: d.Log, users: users, now: time.Now,
		inflight: make(chan struct{}, opt.MaxInFlight), revCache: map[string]revEntry{}}, nil
}

func (s *Server) user(id string) (policy.Subject, bool) {
	i := slices.IndexFunc(s.users, func(u policy.Subject) bool { return u.ID == id })
	if i < 0 {
		return policy.Subject{}, false
	}
	return s.users[i], true
}

// envelope is the only response shape (spec §2.5).
type envelope struct {
	Data       any              `json:"data,omitempty"`
	Hidden     int              `json:"hidden,omitempty"`
	Decision   *policy.Decision `json:"decision,omitempty"`
	EvidenceID string           `json:"evidenceId,omitempty"`
	Code       string           `json:"code,omitempty"`
	Error      string           `json:"error,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, envelope{Code: code, Error: msg})
}

func failClosed(w http.ResponseWriter) {
	fail(w, 503, "FAIL_CLOSED", "A required trust service is unreachable, access denied (fail-closed)")
}

func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		fail(w, 400, "BAD_REQUEST", "Invalid JSON body")
		return false
	}
	return true
}

// Handler builds the routes. Every non-OPTIONS request under /auth and /api passes load shedding.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]bool{"ok": true}) })
	mux.HandleFunc("POST /auth/login", s.login)
	mux.HandleFunc("POST /auth/renew", s.authed(s.renew))
	mux.HandleFunc("POST /auth/logout", s.authed(s.logout))
	mux.HandleFunc("GET /api/evidence", s.authed(s.evidenceList))
	mux.HandleFunc("GET /api/evidence/verify", s.authed(s.evidenceVerify))
	mux.HandleFunc("GET /api/policy", s.authed(s.policyList))
	mux.HandleFunc("PATCH /api/policy/rules/{id}", s.authed(s.policyToggle))
	mux.HandleFunc("GET /api/users", s.authed(s.userList))
	mux.HandleFunc("PATCH /api/users/{id}", s.authed(s.userPatch))
	mux.HandleFunc("GET /api/monitor", s.authed(s.monitor))
	mux.HandleFunc("GET /api/shipment/export", s.authed(s.export))
	mux.HandleFunc("GET /api/{type}", s.authed(s.list))
	mux.HandleFunc("POST /api/{type}", s.authed(s.create))
	mux.HandleFunc("GET /api/{type}/{id}", s.authed(s.read))
	mux.HandleFunc("PATCH /api/{type}/{id}", s.authed(s.update))
	mux.HandleFunc("DELETE /api/{type}/{id}", s.authed(s.remove))
	mux.HandleFunc("POST /api/{type}/{id}/{action}", s.authed(s.transition))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fail(w, 404, "NOT_FOUND", "Not found") })

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if s.opt.HSTS {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.Add("Vary", "Origin")
		if o := r.Header.Get("Origin"); o != "" && slices.Contains(s.opt.Origins, o) {
			h.Set("Access-Control-Allow-Origin", o)
			h.Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Nonce, X-Timestamp, X-Device-Fingerprint, X-Device-Posture")
			h.Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("panic", "path", r.URL.Path, "err", p)
				fail(w, 500, "INTERNAL", "Internal error")
			}
		}()
		if r.URL.Path == "/healthz" {
			mux.ServeHTTP(w, r)
			return
		}
		s.mu.Lock()
		ok := s.global.Take(s.now(), s.opt.GlobalBurst, s.opt.GlobalRate)
		s.mu.Unlock()
		if ok {
			select {
			case s.inflight <- struct{}{}:
				defer func() { <-s.inflight }()
			default:
				ok = false
			}
		}
		if !ok {
			s.metrics.Shed.Add(1)
			fail(w, 503, "LOAD_SHED", "Host is shedding load")
			return
		}
		start := time.Now()
		rec := &statusWriter{ResponseWriter: w, status: 200}
		mux.ServeHTTP(rec, r)
		d := time.Since(start)
		s.metrics.Observe(d)
		s.log.Info("request", "method", r.Method, "path", r.URL.Path, "status", rec.status, "ms", d.Milliseconds())
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }

type session struct {
	UserID    string `json:"userId"`
	FPH       string `json:"fph"`
	ExpiresAt int64  `json:"expiresAt"` // epoch ms
	Issued    int64  `json:"issued"`    // epoch s
	Gen       string `json:"gen"`       // revocation generation at login
}

type request struct {
	*http.Request
	sid, token, nonce, fp string
	sess                  session
	sub                   policy.Subject
	posture               authn.Posture
	env                   policy.Env
	state                 policyState
}

var nonceRe = regexp.MustCompile(`^[0-9a-f]{24}$`)

func hashHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// checkFreshness validates timestamp and single-use nonce. It returns a code, or "" when fine.
func (s *Server) checkFreshness(ctx context.Context, nonce, ts string) (string, error) {
	ms, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || s.now().Sub(time.UnixMilli(ms)).Abs() > s.opt.Skew {
		return "STALE_TIMESTAMP", nil
	}
	ok, err := s.store.SetNX(ctx, "nonce:"+nonce, "1", 2*s.opt.Skew+time.Second)
	if err != nil {
		return "", err
	}
	if !ok {
		return "REPLAY_DETECTED", nil
	}
	return "", nil
}

var freshnessText = map[string]string{"STALE_TIMESTAMP": "Clock skew too large", "REPLAY_DETECTED": "Nonce already used"}

// authed runs the pipeline of spec §2.3.1 in order.
func (s *Server) authed(next func(http.ResponseWriter, *request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		req := &request{Request: r, nonce: r.Header.Get("X-Nonce"), fp: r.Header.Get("X-Device-Fingerprint")}
		req.token = strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer"))

		// token + session
		claims, err := s.signer.Verify(req.token, s.now())
		if err != nil {
			fail(w, 401, "TOKEN_INVALID", "Unknown or revoked token")
			return
		}
		req.sid = claims.Sid
		raw, ok, err := s.store.Get(ctx, "session:"+claims.Sid)
		if err != nil {
			failClosed(w)
			return
		}
		if !ok || json.Unmarshal([]byte(raw), &req.sess) != nil || req.sess.UserID != claims.Sub {
			fail(w, 401, "TOKEN_INVALID", "Unknown or revoked token")
			return
		}
		sub, known := s.user(req.sess.UserID)
		if !known {
			fail(w, 401, "TOKEN_INVALID", "Unknown or revoked token")
			return
		}
		req.sub = sub
		if req.state, err = s.policyState(ctx); err != nil {
			failClosed(w)
			return
		}
		if s.now().UnixMilli() >= req.sess.ExpiresAt {
			s.endSession(ctx, req.sid)
			s.reject(w, req, 401, "TOKEN_EXPIRED", "Token expired")
			return
		}

		// per-user rate limit (no evidence, to avoid amplification)
		ok, err = s.store.Take(ctx, "rl:user:"+sub.ID, s.opt.UserBurst, s.opt.UserRate)
		if err != nil {
			failClosed(w)
			return
		}
		if !ok {
			s.metrics.RateLimited.Add(1)
			fail(w, 429, "RATE_LIMITED", "Too many requests")
			return
		}

		// nonce + timestamp
		if !nonceRe.MatchString(req.nonce) {
			fail(w, 400, "BAD_REQUEST", "X-Nonce must be 24 hex characters")
			return
		}
		code, err := s.checkFreshness(ctx, req.nonce, r.Header.Get("X-Timestamp"))
		if err != nil {
			failClosed(w)
			return
		}
		if code != "" {
			s.reject(w, req, 401, code, freshnessText[code])
			return
		}

		// device binding
		if req.fp == "" || hashHex(req.fp) != req.sess.FPH {
			s.endSession(ctx, req.sid)
			s.log.Warn("security: token used from another device", "user", sub.ID)
			s.reject(w, req, 403, "TOKEN_BINDING_MISMATCH", "Token is bound to another device")
			return
		}

		// revocation (cached; fail closed)
		rev, gen, err := s.revocation(ctx, sub.ID, false)
		if err != nil {
			failClosed(w)
			return
		}
		if rev {
			s.endSession(ctx, req.sid)
			s.reject(w, req, 403, "IDENTITY_REVOKED", "Identity revoked")
			return
		}
		if gen != req.sess.Gen { // revoked (and maybe restored) since login
			s.endSession(ctx, req.sid)
			s.reject(w, req, 401, "TOKEN_INVALID", "Unknown or revoked token")
			return
		}

		req.posture = authn.ParseHeader(r.Header.Get("X-Device-Posture"))
		req.env = req.posture.Env(s.now().In(s.opt.Location).Hour(), s.opt.AllowHourOverride)
		next(w, req)
	}
}

// reject records a DENY for an authenticated but refused request.
func (s *Server) reject(w http.ResponseWriter, req *request, status int, code, msg string) {
	s.metrics.Denied.Add(1)
	id, err := s.record(req, actionName(req.Request), "DENY", true)
	if err != nil {
		s.log.Error("evidence write failed", "err", err)
	}
	writeJSON(w, status, envelope{Code: code, Error: msg, EvidenceID: id})
}

func actionName(r *http.Request) string {
	if a := r.PathValue("action"); a != "" {
		return a
	}
	return r.Method
}

func (s *Server) record(req *request, action, decision string, sync bool) (string, error) {
	return s.ledger.Record(req.Context(), evidence.Event{UserID: req.sub.ID, Fingerprint: req.fp,
		Resource: req.URL.Path, Action: strings.ToUpper(action), Decision: decision, Nonce: req.nonce,
		PolicyVersion: req.state.Version}, sync)
}

func (s *Server) endSession(ctx context.Context, sid string) {
	if err := s.store.Del(context.WithoutCancel(ctx), "session:"+sid); err != nil {
		s.log.Error("session delete failed", "err", err)
	}
	s.metrics.Session(sid, time.Time{})
}

// revocation returns whether id is revoked and its generation. fresh=true bypasses the cache.
func (s *Server) revocation(ctx context.Context, id string, fresh bool) (bool, string, error) {
	gen, _, err := s.store.Get(ctx, "revgen:"+id)
	if err != nil {
		return false, "", err
	}
	marked, _, err := s.store.Get(ctx, "revoked:"+id) // set by either Host, effective immediately
	if err != nil {
		return false, "", err
	}
	s.mu.Lock()
	c, ok := s.revCache[id]
	s.mu.Unlock()
	if !fresh && ok && c.gen == gen && s.now().Sub(c.at) < s.opt.CacheTTL {
		return c.revoked || marked == "1", gen, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	revoked, err := s.chain.Revoked(cctx, id)
	s.metrics.ChainUp.Store(err == nil)
	if err != nil {
		return false, "", err
	}
	s.mu.Lock()
	s.revCache[id] = revEntry{revoked, gen, s.now()}
	s.mu.Unlock()
	return revoked || marked == "1", gen, nil
}

type policyState struct {
	Version  int      `json:"version"`
	Disabled []string `json:"disabled"`
}

// policyState is shared through the store; an empty store is seeded from the chain.
func (s *Server) policyState(ctx context.Context) (policyState, error) {
	var st policyState
	raw, ok, err := s.store.Get(ctx, "policy:state")
	if err != nil {
		return st, err
	}
	if ok {
		return st, json.Unmarshal([]byte(raw), &st)
	}
	p, found, err := s.chain.CurrentPolicy(ctx)
	if err != nil {
		return st, err
	}
	st = policyState{Version: s.engine.Bundle.PolicyVersion, Disabled: []string{}}
	if found {
		st = policyState{p.Version, p.Disabled}
	}
	b, _ := json.Marshal(st)
	_, err = s.store.SetNX(ctx, "policy:state", string(b), 0)
	return st, err
}

func (s *Server) bundleHash(disabled []string) string {
	sorted := slices.Clone(disabled)
	slices.Sort(sorted)
	b, _ := json.Marshal(sorted)
	return hashHex(string(policybundle.V7) + string(b))
}

// backendError maps adapter errors to the contract.
func (s *Server) backendError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, backendclient.ErrNotFound):
		fail(w, 404, "NOT_FOUND", "Not found")
	case errors.Is(err, backendclient.ErrCircuitOpen):
		fail(w, 503, "CIRCUIT_OPEN", "Back-end temporarily unavailable")
	default:
		s.log.Warn("backend error", "err", err)
		fail(w, 503, "CIRCUIT_OPEN", "Back-end temporarily unavailable")
	}
}
