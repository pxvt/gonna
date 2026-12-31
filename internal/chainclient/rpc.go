package chainclient

// RPC talks to an EVM node over JSON-RPC using node-managed (unlocked) accounts, as Anvil and
// Hardhat offer. Besu does not: it needs client-side secp256k1 signing, which is not written.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Deployments is written by cmd/chaindeploy.
type Deployments struct {
	ChainID          string `json:"chainId"`
	IdentityRegistry string `json:"IdentityRegistry"`
	RevocationList   string `json:"RevocationList"`
	EvidenceLog      string `json:"EvidenceLog"`
	PolicyContract   string `json:"PolicyContract"`
}

// Node is a minimal JSON-RPC client.
type Node struct {
	URL    string
	client http.Client
	cache  sync.Map // signature -> keccak word
}

func (n *Node) Call(ctx context.Context, out any, method string, params ...any) error {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", n.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer res.Body.Close()
	var reply struct {
		Result json.RawMessage
		Error  *struct{ Message string }
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&reply); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if reply.Error != nil {
		return fmt.Errorf("%w: %s: %s", ErrUnavailable, method, reply.Error.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(reply.Result, out)
}

// Keccak asks the node, so no hashing library is needed here.
func (n *Node) Keccak(ctx context.Context, s string) (word, error) {
	if w, ok := n.cache.Load(s); ok {
		return w.(word), nil
	}
	var h string
	var w word
	if err := n.Call(ctx, &h, "web3_sha3", toHex([]byte(s))); err != nil {
		return w, err
	}
	b, err := fromHex(h)
	if err != nil || len(b) != 32 {
		return w, errABI
	}
	copy(w[:], b)
	n.cache.Store(s, w)
	return w, nil
}

type receipt struct {
	Status          string
	BlockNumber     string
	ContractAddress string
	Logs            []logEntry
}

type logEntry struct {
	Address     string
	Topics      []string
	Data        string
	BlockNumber string
}

// Send submits a transaction from an unlocked account and waits until it is mined.
func (n *Node) Send(ctx context.Context, from, to string, data []byte) (receipt, error) {
	var r receipt
	tx := map[string]string{"from": from, "data": toHex(data)}
	if to != "" {
		tx["to"] = to
	}
	var hash string
	if err := n.Call(ctx, &hash, "eth_sendTransaction", tx); err != nil {
		return r, err
	}
	for {
		var got *receipt
		if err := n.Call(ctx, &got, "eth_getTransactionReceipt", hash); err != nil {
			return r, err
		}
		if got != nil {
			if got.Status != "0x1" {
				return r, fmt.Errorf("%w: transaction reverted", ErrUnavailable)
			}
			return *got, nil
		}
		select {
		case <-ctx.Done():
			return r, fmt.Errorf("%w: %v", ErrUnavailable, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (n *Node) data(ctx context.Context, sig string, args ...any) ([]byte, error) {
	h, err := n.Keccak(ctx, sig)
	if err != nil {
		return nil, err
	}
	return append(h[:4:4], encodeArgs(args...)...), nil
}

// Read performs an eth_call.
func (n *Node) read(ctx context.Context, to, sig string, args ...any) (words, error) {
	data, err := n.data(ctx, sig, args...)
	if err != nil {
		return nil, err
	}
	var out string
	if err := n.Call(ctx, &out, "eth_call", map[string]string{"to": to, "data": toHex(data)}, "latest"); err != nil {
		return nil, err
	}
	return fromHex(out)
}

// Transact calls a state-changing function.
func (n *Node) Transact(ctx context.Context, from, to, sig string, args ...any) (receipt, error) {
	data, err := n.data(ctx, sig, args...)
	if err != nil {
		return receipt{}, err
	}
	return n.Send(ctx, from, to, data)
}

// RPC implements Chain.
type RPC struct {
	node    Node
	at      Deployments
	from    string
	ruleIDs []string
}

func NewRPC(ctx context.Context, url, deploymentsFile string, account int, ruleIDs []string) (*RPC, error) {
	raw, err := os.ReadFile(deploymentsFile)
	if err != nil {
		return nil, fmt.Errorf("deployments (run chaindeploy first): %w", err)
	}
	c := &RPC{node: Node{URL: url}, ruleIDs: ruleIDs}
	if err := json.Unmarshal(raw, &c.at); err != nil {
		return nil, err
	}
	var accounts []string
	if err := c.node.Call(ctx, &accounts, "eth_accounts"); err != nil {
		return nil, err
	}
	if account < 0 || account >= len(accounts) {
		return nil, fmt.Errorf("chain node has %d unlocked accounts, need index %d", len(accounts), account)
	}
	c.from = accounts[account]
	for _, addr := range []string{c.at.IdentityRegistry, c.at.RevocationList, c.at.EvidenceLog, c.at.PolicyContract} {
		var code string
		if err := c.node.Call(ctx, &code, "eth_getCode", addr, "latest"); err != nil {
			return nil, err
		}
		if len(code) <= 2 {
			return nil, fmt.Errorf("no contract at %s (stale deployments file?)", addr)
		}
	}
	return c, nil
}

func (c *RPC) Ping(ctx context.Context) error { return c.node.Call(ctx, nil, "eth_blockNumber") }

func (c *RPC) Identity(ctx context.Context, id string) (Identity, error) {
	w, err := c.node.read(ctx, c.at.IdentityRegistry, "getIdentity(string)", id)
	if err != nil {
		return Identity{}, err
	}
	_, key, err1 := w.dynamic(0, 1)
	alg, err2 := w.uint(1)
	exists, err3 := w.uint(2)
	if err := errors.Join(err1, err2, err3); err != nil {
		return Identity{}, err
	}
	return Identity{PubKey: key, Alg: uint8(alg), Exists: exists == 1}, nil
}

func (c *RPC) Revoked(ctx context.Context, id string) (bool, error) {
	w, err := c.node.read(ctx, c.at.RevocationList, "isRevoked(string)", id)
	if err != nil {
		return false, err
	}
	v, err := w.uint(0)
	return v == 1, err
}

func (c *RPC) SetRevoked(ctx context.Context, id string, revoked bool) error {
	_, err := c.node.Transact(ctx, c.from, c.at.RevocationList, "setRevoked(string,bool)", id, boolWord(revoked))
	return err
}

func hashWord(h string) (w word, err error) {
	b, err := fromHex(h)
	if err != nil || len(b) != 32 {
		return w, errABI
	}
	copy(w[:], b)
	return w, nil
}

func quantity(s string) (n uint64) {
	_, _ = fmt.Sscanf(strings.TrimPrefix(s, "0x"), "%x", &n)
	return
}

func (c *RPC) AnchorDecision(ctx context.Context, _, hash string) (uint64, error) {
	w, err := hashWord(hash)
	if err != nil {
		return 0, err
	}
	r, err := c.node.Transact(ctx, c.from, c.at.EvidenceLog, "anchorDecision(bytes32)", w)
	return quantity(r.BlockNumber), err
}

func (c *RPC) AnchorBatch(ctx context.Context, b Batch) (Batch, error) {
	root, err := hashWord(b.Root)
	if err != nil {
		return b, err
	}
	r, err := c.node.Transact(ctx, c.from, c.at.EvidenceLog, "anchorBatch(bytes32,uint64,uint64,uint64)",
		root, uintWord(uint64(b.Count)), uintWord(b.First), uintWord(b.Last))
	if err != nil {
		return b, err
	}
	if len(r.Logs) != 1 || len(r.Logs[0].Topics) != 2 {
		return b, errABI
	}
	id, err := hashWord(r.Logs[0].Topics[1])
	if err != nil {
		return b, err
	}
	b.ID, _ = words(id[:]).uint(0)
	b.Block = quantity(r.BlockNumber)
	return b, nil
}

// sameAddress reports whether an ABI word holds addr.
func sameAddress(w word, addr string) bool {
	b, err := fromHex(addr)
	return err == nil && len(b) == 20 && bytes.Equal(w[12:], b)
}

func (c *RPC) logs(ctx context.Context, event string) ([]logEntry, error) {
	topic, err := c.node.Keccak(ctx, event)
	if err != nil {
		return nil, err
	}
	var out []logEntry
	err = c.node.Call(ctx, &out, "eth_getLogs", map[string]any{
		"address": c.at.EvidenceLog, "fromBlock": "0x0", "toBlock": "latest", "topics": []string{toHex(topic[:])}})
	return out, err
}

// Anchors returns what this node's account anchored; host is only copied into the result.
func (c *RPC) Anchors(ctx context.Context, host string) ([]Decision, []Batch, error) {
	var decisions []Decision
	var batches []Batch
	logs, err := c.logs(ctx, "DecisionAnchored(bytes32,address,uint256)")
	if err != nil {
		return nil, nil, err
	}
	for _, l := range logs {
		data, err := fromHex(l.Data)
		if err != nil || len(l.Topics) != 2 {
			return nil, nil, errABI
		}
		sender, err := words(data).at(0)
		if err != nil {
			return nil, nil, err
		}
		if sameAddress(sender, c.from) {
			decisions = append(decisions, Decision{strings.TrimPrefix(l.Topics[1], "0x"), host, quantity(l.BlockNumber)})
		}
	}
	logs, err = c.logs(ctx, "BatchAnchored(uint256,bytes32,address)")
	if err != nil {
		return nil, nil, err
	}
	for _, l := range logs {
		if len(l.Topics) != 2 {
			return nil, nil, errABI
		}
		id, err := hashWord(l.Topics[1])
		if err != nil {
			return nil, nil, err
		}
		w, err := c.node.read(ctx, c.at.EvidenceLog, "getBatch(uint256)", id)
		if err != nil {
			return nil, nil, err
		}
		root, err1 := w.at(0)
		count, err2 := w.uint(1)
		sender, err3 := w.at(2)
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, nil, err
		}
		if sameAddress(sender, c.from) {
			n, _ := words(id[:]).uint(0)
			batches = append(batches, Batch{ID: n, Root: strings.TrimPrefix(toHex(root[:]), "0x"),
				Count: int(count), Host: host, Block: quantity(l.BlockNumber)})
		}
	}
	return decisions, batches, nil
}

func (c *RPC) PublishPolicy(ctx context.Context, p Policy) error {
	bundle, err := hashWord(p.BundleHash)
	if err != nil {
		return err
	}
	off := []word{}
	for _, id := range p.Disabled {
		h, err := c.node.Keccak(ctx, id)
		if err != nil {
			return err
		}
		off = append(off, h)
	}
	_, err = c.node.Transact(ctx, c.from, c.at.PolicyContract, "publish(uint32,bytes32,bytes32[])",
		uintWord(uint64(p.Version)), bundle, off)
	return err
}

func (c *RPC) CurrentPolicy(ctx context.Context) (Policy, bool, error) {
	w, err := c.node.read(ctx, c.at.PolicyContract, "current()")
	if err != nil {
		return Policy{}, false, err
	}
	v, err1 := w.uint(0)
	bundle, err2 := w.at(1)
	if err := errors.Join(err1, err2); err != nil || v == 0 {
		return Policy{}, false, err
	}
	w, err = c.node.read(ctx, c.at.PolicyContract, "disabled()")
	if err != nil {
		return Policy{}, false, err
	}
	n, data, err := w.dynamic(0, 32)
	if err != nil {
		return Policy{}, false, err
	}
	off := map[word]bool{}
	for i := range n {
		h, _ := words(data).at(i)
		off[h] = true
	}
	p := Policy{Version: int(v), BundleHash: strings.TrimPrefix(toHex(bundle[:]), "0x"), Disabled: []string{}}
	for _, id := range c.ruleIDs {
		h, err := c.node.Keccak(ctx, id)
		if err != nil {
			return Policy{}, false, err
		}
		if off[h] {
			p.Disabled = append(p.Disabled, id)
		}
	}
	return p, true, nil
}

// AddressArray ABI-encodes a constructor argument (used by cmd/chaindeploy).
func AddressArray(addrs []string) ([]byte, error) {
	list := []word{}
	for _, a := range addrs {
		b, err := fromHex(a)
		if err != nil || len(b) != 20 {
			return nil, fmt.Errorf("bad address %q", a)
		}
		var w word
		copy(w[12:], b)
		list = append(list, w)
	}
	return encodeArgs(list), nil
}

// Register writes one identity to the registry.
func (n *Node) Register(ctx context.Context, from, registry, id string, i Identity) error {
	_, err := n.Transact(ctx, from, registry, "register(string,bytes,uint8)", id, i.PubKey, uintWord(uint64(i.Alg)))
	return err
}
