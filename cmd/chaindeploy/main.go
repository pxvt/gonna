// Command chaindeploy deploys the test contracts to a local EVM node and registers the identities.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"gonna/chain"
	"gonna/internal/chainclient"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	node := &chainclient.Node{URL: env("CHAIN_RPC", "http://chain:8545")}
	ids, err := chainclient.ReadRegistry(env("IDENTITY_REGISTRY_FILE", "keys/registry.json"))
	if err != nil {
		return err
	}
	var code map[string]string
	if err := json.Unmarshal(chain.Artifacts, &code); err != nil {
		return err
	}
	var accounts []string
	for {
		if err = node.Call(ctx, &accounts, "eth_accounts"); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Second):
		}
	}
	if len(accounts) < 3 {
		return fmt.Errorf("need 3 unlocked accounts (deployer, two Hosts), node has %d", len(accounts))
	}
	admin := accounts[0]
	ctor, err := chainclient.AddressArray(accounts[:3])
	if err != nil {
		return err
	}
	out := chainclient.Deployments{}
	for name, addr := range map[string]*string{"IdentityRegistry": &out.IdentityRegistry, "RevocationList": &out.RevocationList,
		"EvidenceLog": &out.EvidenceLog, "PolicyContract": &out.PolicyContract} {
		bytecode, err := hex.DecodeString(strings.TrimPrefix(code[name], "0x"))
		if err != nil || len(bytecode) == 0 {
			return fmt.Errorf("no bytecode for %s", name)
		}
		r, err := node.Send(ctx, admin, "", append(bytecode, ctor...))
		if err != nil {
			return fmt.Errorf("deploy %s: %w", name, err)
		}
		*addr = r.ContractAddress
	}
	for id, i := range ids {
		if err := node.Register(ctx, admin, out.IdentityRegistry, id, i); err != nil {
			return fmt.Errorf("register %s: %w", id, err)
		}
	}
	if err := node.Call(ctx, &out.ChainID, "eth_chainId"); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(out, "", " ")
	path := env("CHAIN_DEPLOYMENTS", "/shared/deployments.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return err
	}
	log.Printf("deployed to chain %s, %d identities registered, wrote %s", out.ChainID, len(ids), path)
	return nil
}
