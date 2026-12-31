// Package chainclient is the Host's view of the four contracts (appendix §F).
//
// Only the in-process DevChain exists today. A Besu implementation must be generated with
// abigen from the ABI published by trustchain-blockchain (make bindings).
package chainclient

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
)

var ErrUnavailable = errors.New("chain unavailable")

type Identity struct {
	PubKey []byte
	Alg    uint8 // 1 = ES256-RAW
	Exists bool
}

type Decision struct {
	Hash  string `json:"hash"`
	Host  string `json:"host"`
	Block uint64 `json:"block"`
}

type Batch struct {
	ID    uint64 `json:"id"`
	Root  string `json:"root"`
	Count int    `json:"count"`
	First uint64 `json:"firstSeq"`
	Last  uint64 `json:"lastSeq"`
	Host  string `json:"host"`
	Block uint64 `json:"block"`
}

type Policy struct {
	Version    int      `json:"version"`
	BundleHash string   `json:"bundleHash"`
	Disabled   []string `json:"disabled"`
}

type Chain interface {
	Ping(ctx context.Context) error
	Identity(ctx context.Context, id string) (Identity, error)
	Revoked(ctx context.Context, id string) (bool, error)
	SetRevoked(ctx context.Context, id string, revoked bool) error
	AnchorDecision(ctx context.Context, host, hash string) (uint64, error)
	AnchorBatch(ctx context.Context, b Batch) (Batch, error)
	Anchors(ctx context.Context, host string) ([]Decision, []Batch, error)
	PublishPolicy(ctx context.Context, p Policy) error
	CurrentPolicy(ctx context.Context) (Policy, bool, error)
}

type devState struct {
	Block     uint64          `json:"block"`
	Revoked   map[string]bool `json:"revoked"`
	Decisions []Decision      `json:"decisions"`
	Batches   []Batch         `json:"batches"`
	Policy    *Policy         `json:"policy,omitempty"`
}

// DevChain is a lab stand-in persisted to a JSON file. It offers NO tamper resistance.
type DevChain struct {
	mu         sync.Mutex
	path       string
	identities map[string]Identity
	state      devState
	down       bool
	offline    bool
}

// NewOff is used when no blockchain runs: identities come from the registry file, revocations and
// anchors live in memory only, and evidence is reported as "local", never as "anchored".
func NewOff(identities map[string]Identity) *DevChain {
	return &DevChain{identities: identities, state: devState{Revoked: map[string]bool{}}, offline: true}
}

// Offline reports that "anchoring" proves nothing.
func (d *DevChain) Offline() bool { return d.offline }

// NewDev loads identities from a registry file: {"u-x":{"alg":1,"pubKeyHex":"04..."}}.
// path may be empty to keep state in memory.
func NewDev(path string, identities map[string]Identity) (*DevChain, error) {
	d := &DevChain{path: path, identities: identities, state: devState{Revoked: map[string]bool{}}}
	if path == "" {
		return d, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &d.state); err != nil {
		return nil, err
	}
	if d.state.Revoked == nil {
		d.state.Revoked = map[string]bool{}
	}
	return d, nil
}

func ReadRegistry(path string) (map[string]Identity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[string]struct {
		Alg       uint8  `json:"alg"`
		PubKeyHex string `json:"pubKeyHex"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	out := map[string]Identity{}
	for id, v := range m {
		key, err := hex.DecodeString(v.PubKeyHex)
		if err != nil {
			return nil, err
		}
		out[id] = Identity{PubKey: key, Alg: v.Alg, Exists: true}
	}
	return out, nil
}

// SetDown simulates an unreachable chain.
func (d *DevChain) SetDown(down bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.down = down
}

func (d *DevChain) with(ctx context.Context, write bool, fn func()) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down || ctx.Err() != nil {
		return ErrUnavailable
	}
	fn()
	if !write || d.path == "" {
		return nil
	}
	raw, err := json.Marshal(d.state)
	if err != nil {
		return err
	}
	if err := os.WriteFile(d.path+".tmp", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(d.path+".tmp", d.path)
}

func (d *DevChain) Ping(ctx context.Context) error { return d.with(ctx, false, func() {}) }

func (d *DevChain) Identity(ctx context.Context, id string) (out Identity, err error) {
	err = d.with(ctx, false, func() { out = d.identities[id] })
	return
}

func (d *DevChain) Revoked(ctx context.Context, id string) (out bool, err error) {
	err = d.with(ctx, false, func() { out = d.state.Revoked[id] })
	return
}

func (d *DevChain) SetRevoked(ctx context.Context, id string, revoked bool) error {
	return d.with(ctx, true, func() { d.state.Block++; d.state.Revoked[id] = revoked })
}

func (d *DevChain) AnchorDecision(ctx context.Context, host, hash string) (block uint64, err error) {
	err = d.with(ctx, true, func() {
		d.state.Block++
		block = d.state.Block
		d.state.Decisions = append(d.state.Decisions, Decision{hash, host, block})
	})
	return
}

func (d *DevChain) AnchorBatch(ctx context.Context, b Batch) (out Batch, err error) {
	err = d.with(ctx, true, func() {
		d.state.Block++
		b.ID, b.Block = uint64(len(d.state.Batches)+1), d.state.Block
		d.state.Batches = append(d.state.Batches, b)
		out = b
	})
	return
}

func (d *DevChain) Anchors(ctx context.Context, host string) (dec []Decision, bat []Batch, err error) {
	err = d.with(ctx, false, func() {
		for _, x := range d.state.Decisions {
			if x.Host == host {
				dec = append(dec, x)
			}
		}
		for _, x := range d.state.Batches {
			if x.Host == host {
				bat = append(bat, x)
			}
		}
	})
	return
}

func (d *DevChain) PublishPolicy(ctx context.Context, p Policy) error {
	return d.with(ctx, true, func() {
		d.state.Block++
		p.Disabled = slices.Clone(p.Disabled)
		d.state.Policy = &p
	})
}

func (d *DevChain) CurrentPolicy(ctx context.Context) (p Policy, ok bool, err error) {
	err = d.with(ctx, false, func() {
		if d.state.Policy != nil {
			p, ok = *d.state.Policy, true
		}
	})
	return
}
