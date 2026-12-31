// Command host runs the gonna Host gateway.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"gonna/internal/backendclient"
	"gonna/internal/chainclient"
	"gonna/internal/evidence"
	"gonna/internal/gateway"
	"gonna/internal/observability"
	"gonna/internal/policy"
	"gonna/internal/store"
	"gonna/internal/token"
	policybundle "gonna/policy"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func duration(k string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s: invalid duration %q", k, v)
	}
	return d, nil
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mode, err := selectModes()
	if err != nil {
		return err
	}
	log.Info("modes", "gonna", mode.name, "chain", mode.chain, "backend", mode.backend)
	if mode.chain != "rpc" {
		log.Warn("no blockchain: identities come from the registry file; revocations and evidence are lost on restart")
	}
	if mode.backend == "memory" {
		log.Warn("in-memory demo data: changes are lost on restart")
	}

	hostID := env("HOST_ID", "host-1")
	dataDir := env("DATA_DIR", "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}

	opt := gateway.Defaults()
	opt.ChainMode = mode.chain
	if opt.TokenTTL, err = duration("TOKEN_TTL", opt.TokenTTL); err != nil {
		return err
	}
	if opt.SessionMax, err = duration("SESSION_MAX", opt.SessionMax); err != nil {
		return err
	}
	if opt.CacheTTL, err = duration("DECISION_CACHE_TTL", opt.CacheTTL); err != nil {
		return err
	}
	if opt.Location, err = time.LoadLocation(env("POLICY_TZ", "Asia/Ho_Chi_Minh")); err != nil {
		return err
	}
	if opt.AllowHourOverride, err = strconv.ParseBool(env("ALLOW_HOUR_OVERRIDE", "false")); err != nil {
		return fmt.Errorf("ALLOW_HOUR_OVERRIDE: %w", err)
	}
	if o := os.Getenv("CORS_ALLOW_ORIGINS"); o != "" {
		opt.Origins = strings.Split(o, ",")
	}

	cert, key := os.Getenv("TLS_CERT"), os.Getenv("TLS_KEY")
	useTLS := cert != "" && key != ""
	proxyTLS := os.Getenv("TLS_TERMINATED_BY_PROXY") == "true" // e.g. Render's edge
	if !useTLS && !proxyTLS && os.Getenv("ALLOW_INSECURE_HTTP") != "true" {
		return errors.New("set TLS_CERT and TLS_KEY, or TLS_TERMINATED_BY_PROXY=true (lab only: ALLOW_INSECURE_HTTP=true)")
	}
	opt.HSTS = useTLS || proxyTLS

	engine, err := policy.Load(policybundle.V7)
	if err != nil {
		return err
	}
	identities, err := chainclient.ReadRegistry(env("IDENTITY_REGISTRY_FILE", "keys/registry.json"))
	if err != nil {
		return fmt.Errorf("identity registry (run `make keys`): %w", err)
	}
	chain, err := openChain(ctx, mode.chain, dataDir, identities, engine)
	if err != nil {
		return err
	}

	var st store.Store = store.NewMemory()
	if url := os.Getenv("REDIS_URL"); url != "" {
		r, err := store.NewRedis(url)
		if err != nil {
			return err
		}
		if err := r.Ping(ctx); err != nil {
			return fmt.Errorf("redis: %w", err)
		}
		st = r
	}

	tokenKey, err := token.LoadKey(env("TOKEN_SIGNING_KEY", filepath.Join(dataDir, "token.pem")), mode.generateKeys)
	if err != nil {
		return err
	}
	evidenceKey, err := token.LoadKey(env("EVIDENCE_SIGNING_KEY", filepath.Join(dataDir, "evidence.pem")), mode.generateKeys)
	if err != nil {
		return err
	}
	pub, err := token.PublicPEM(&tokenKey.PublicKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dataDir, "host-token-pub.pem"), pub, 0o644); err != nil {
		return err
	}

	ledger, err := evidence.Open(filepath.Join(dataDir, "evidence"), hostID, evidenceKey, chain)
	if err != nil {
		return err
	}
	if mode.chain == "off" { // the only trace that survives a restart is the platform's log
		ledger.Sink = func(r evidence.Record) { log.Info("evidence", "record", r) }
	}
	next, backendTimeout, probeEvery, err := openBackend(mode)
	if err != nil {
		return err
	}
	backend := &backendclient.Breaker{Next: next, Timeout: backendTimeout, Threshold: 3, Cooldown: 8 * time.Second}
	metrics := observability.New()

	srv, err := gateway.New(opt, gateway.Deps{Engine: engine, Store: st, Chain: chain, Backend: backend,
		Ledger: ledger, Signer: &token.Signer{Key: tokenKey, KID: hostID + "-token", Issuer: hostID},
		Metrics: metrics, Log: log})
	if err != nil {
		return err
	}

	go ledger.Run(ctx, 5*time.Second)
	if probeEvery > 0 {
		go func() { // low, fixed frequency
			t := time.NewTicker(probeEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					_ = backend.Health(ctx)
				}
			}
		}()
	}
	go func() { // chain probe
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				metrics.ChainUp.Store(chain.Ping(cctx) == nil)
				cancel()
			}
		}
	}()

	newServer := func(addr string, h http.Handler) *http.Server {
		return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	}
	mm := http.NewServeMux()
	mm.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		depth, lag := ledger.Queue()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		metrics.WritePrometheus(w, depth, lag, backend.State())
	})
	metricsSrv := newServer(env("METRICS_ADDR", "127.0.0.1:9090"), mm)
	api := newServer(env("LISTEN_ADDR", ":"+env("PORT", "8443")), srv.Handler())

	errs := make(chan error, 2)
	go func() {
		// Metrics must never take the access path down.
		if err := metricsSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			log.Warn("metrics listener stopped", "err", err)
		}
	}()
	go func() {
		log.Info("listening", "addr", api.Addr, "tls", useTLS, "proxyTLS", proxyTLS, "host", hostID)
		if useTLS {
			errs <- api.ListenAndServeTLS(cert, key)
		} else {
			errs <- api.ListenAndServe()
		}
	}()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = metricsSrv.Shutdown(shutdown)
	err = api.Shutdown(shutdown)
	ledger.Flush(shutdown)
	return err
}
