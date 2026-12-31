package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"gonna/internal/backendclient"
	"gonna/internal/chainclient"
	"gonna/internal/policy"
)

type modes struct {
	name, chain, backend string
	generateKeys         bool
}

// selectModes resolves GONNA_MODE:
//
//	online     Front-end -> Host -> Back-end, no blockchain (Render)
//	chaintest  Host + a local EVM chain over JSON-RPC (Docker network)
//	(empty)    single-process lab: CHAIN_MODE=dev BACKEND_MODE=memory
func selectModes() (modes, error) {
	m := modes{name: os.Getenv("GONNA_MODE"), chain: os.Getenv("CHAIN_MODE"), backend: os.Getenv("BACKEND_MODE")}
	fixed := func(chain, backend string) error {
		if m.chain != "" && m.chain != chain {
			return fmt.Errorf("GONNA_MODE=%s uses CHAIN_MODE=%s, not %q", m.name, chain, m.chain)
		}
		m.chain = chain
		if m.backend == "" {
			m.backend = backend
		}
		return nil
	}
	var err error
	switch m.name {
	case "online":
		err = fixed("off", "http") // keys must be provided: new ones on every wake-up would break the Back-end
	case "chaintest":
		m.generateKeys = true
		err = fixed("rpc", "memory")
	case "":
		m.name, m.generateKeys = "lab", true
		if m.chain != "dev" || m.backend != "memory" {
			err = errors.New("set GONNA_MODE=online or chaintest (single-process lab: CHAIN_MODE=dev BACKEND_MODE=memory)")
		}
	default:
		err = fmt.Errorf("unknown GONNA_MODE %q", m.name)
	}
	if err == nil && m.backend != "memory" && m.backend != "http" {
		err = fmt.Errorf("BACKEND_MODE must be memory or http, not %q", m.backend)
	}
	return m, err
}

func openChain(ctx context.Context, mode, dataDir string, ids map[string]chainclient.Identity, engine *policy.Engine) (chainclient.Chain, error) {
	switch mode {
	case "off":
		return chainclient.NewOff(ids), nil
	case "dev":
		return chainclient.NewDev(filepath.Join(dataDir, "devchain.json"), ids)
	}
	account, err := strconv.Atoi(env("CHAIN_ACCOUNT_INDEX", "1"))
	if err != nil {
		return nil, fmt.Errorf("CHAIN_ACCOUNT_INDEX: %w", err)
	}
	rules := make([]string, len(engine.Bundle.Rules))
	for i, r := range engine.Bundle.Rules {
		rules[i] = r.ID
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return chainclient.NewRPC(cctx, env("CHAIN_RPC", "http://chain:8545"), env("CHAIN_DEPLOYMENTS", "/shared/deployments.json"), account, rules)
}

func openBackend(m modes) (backendclient.Backend, time.Duration, time.Duration, error) {
	timeout, probe := 800*time.Millisecond, 15*time.Second
	if m.name == "online" { // sleeping free services wake slowly, and probing them burns instance hours
		timeout, probe = 10*time.Second, 0
	}
	timeout, err := duration("BACKEND_TIMEOUT", timeout)
	if err != nil {
		return nil, 0, 0, err
	}
	if timeout > 25*time.Second {
		return nil, 0, 0, errors.New("BACKEND_TIMEOUT must be at most 25s (server write timeout is 30s)")
	}
	if probe, err = duration("BACKEND_PROBE_INTERVAL", probe); err != nil {
		return nil, 0, 0, err
	}
	if m.backend == "memory" {
		b, err := backendclient.NewMemory()
		return b, timeout, probe, err
	}
	b, err := backendclient.NewHTTP(os.Getenv("BACKEND_URL"), os.Getenv("BACKEND_API_KEY"), m.name != "online")
	return b, timeout, probe, err
}
