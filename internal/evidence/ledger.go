// Package evidence writes the signed hash chain, anchors it on chain and verifies it (appendix §H.1).
package evidence

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"gonna/internal/authn"
	"gonna/internal/chainclient"
	"gonna/internal/token"
)

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Record is one immutable ledger line. Seq and Sync are bookkeeping and are not hashed.
type Record struct {
	Seq           uint64 `json:"seq"`
	Sync          bool   `json:"sync"`
	EvidenceID    string `json:"evidence_id"`
	Timestamp     string `json:"timestamp"`
	HostID        string `json:"host_id"`
	Subject       string `json:"subject"`
	Device        string `json:"device"`
	Resource      string `json:"resource"`
	Action        string `json:"action"`
	Decision      string `json:"decision"`
	PolicyVersion int    `json:"policy_version"`
	RequestHash   string `json:"request_hash"`
	PrevHash      string `json:"prev_hash"`
	Hash          string `json:"hash"`
	Signature     string `json:"signature"`
}

func (r Record) computeHash() string {
	return sha(canonical(map[string]any{
		"evidence_id": r.EvidenceID, "timestamp": r.Timestamp, "host_id": r.HostID,
		"subject": r.Subject, "device": r.Device, "resource": r.Resource, "action": r.Action,
		"decision": r.Decision, "policy_version": r.PolicyVersion,
		"request_hash": r.RequestHash, "prev_hash": r.PrevHash,
	}))
}

// View is a Record plus anchoring status.
type View struct {
	Record
	Status  string `json:"status"`
	Block   uint64 `json:"block,omitempty"`
	BatchID uint64 `json:"batchId,omitempty"`
}

type anchor struct {
	Seqs  []uint64 `json:"seqs"`
	Block uint64   `json:"block"`
	Batch uint64   `json:"batch,omitempty"`
}

type Event struct {
	UserID, Fingerprint, Resource, Action, Decision, Nonce string
	PolicyVersion                                          int
}

type Ledger struct {
	Host    string
	Key     *ecdsa.PrivateKey
	Chain   chainclient.Chain
	Timeout time.Duration
	BatchN  int

	dir string
	// gate: anchoring holds it shared, Verify exclusively, so Verify never sees a half-written anchor.
	gate    sync.RWMutex
	flushMu sync.Mutex

	mu       sync.Mutex
	records  []Record
	anchored map[uint64]anchor
	inflight map[uint64]bool
	pending  map[uint64]time.Time
	wake     chan struct{}

	// Sink, when set, receives every stored record (e.g. to copy it to stdout).
	Sink func(Record)
}

func Open(dir, host string, key *ecdsa.PrivateKey, chain chainclient.Chain) (*Ledger, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Ledger{Host: host, Key: key, Chain: chain, Timeout: 10 * time.Second, BatchN: 10, dir: dir,
		anchored: map[uint64]anchor{}, inflight: map[uint64]bool{}, pending: map[uint64]time.Time{},
		wake: make(chan struct{}, 1)}
	records, anchors, err := l.load()
	if err != nil {
		return nil, err
	}
	l.records, l.anchored = records, anchors
	for _, r := range records {
		if _, ok := anchors[r.Seq]; !ok {
			l.pending[r.Seq] = time.Now()
		}
	}
	return l, nil
}

func (l *Ledger) load() ([]Record, map[uint64]anchor, error) {
	var records []Record
	anchors := map[uint64]anchor{}
	err := readLines(filepath.Join(l.dir, "ledger.jsonl"), func(line []byte) error {
		var r Record
		err := json.Unmarshal(line, &r)
		records = append(records, r)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	err = readLines(filepath.Join(l.dir, "anchors.jsonl"), func(line []byte) error {
		var a anchor
		err := json.Unmarshal(line, &a)
		for _, s := range a.Seqs {
			anchors[s] = a
		}
		return err
	})
	return records, anchors, err
}

func readLines(path string, fn func([]byte) error) error {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; s.Scan(); n++ {
		if err := fn(s.Bytes()); err != nil {
			return fmt.Errorf("%s line %d: %w", path, n, err)
		}
	}
	return s.Err()
}

func appendLine(path string, v any, sync bool) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return err
	}
	if sync {
		return f.Sync()
	}
	return nil
}

func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// Record appends an event. With sync=true it waits for the chain (or leaves it queued on failure).
// An error means the evidence was NOT stored and the caller must not grant access.
func (l *Ledger) Record(ctx context.Context, e Event, sync bool) (string, error) {
	l.mu.Lock()
	r := Record{Seq: 1, Sync: sync, EvidenceID: uuid(),
		Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), HostID: l.Host,
		Subject: sha(e.UserID)[:16], Device: sha(e.Fingerprint)[:16],
		Resource: strings.ToValidUTF8(e.Resource, "\uFFFD"), Action: e.Action, Decision: e.Decision,
		PolicyVersion: e.PolicyVersion, PrevHash: genesis,
		RequestHash: sha(canonical(map[string]any{"resource": e.Resource, "action": e.Action, "nonce": e.Nonce}))}
	if n := len(l.records); n > 0 {
		r.Seq, r.PrevHash = l.records[n-1].Seq+1, l.records[n-1].Hash
	}
	r.Hash = r.computeHash()
	sig, err := token.SignRaw(l.Key, []byte(r.Hash))
	if err == nil {
		r.Signature = hex.EncodeToString(sig)
		err = appendLine(filepath.Join(l.dir, "ledger.jsonl"), r, sync)
	}
	if err != nil {
		l.mu.Unlock()
		return "", err
	}
	l.records = append(l.records, r)
	l.pending[r.Seq] = time.Now()
	if sync {
		l.inflight[r.Seq] = true
	}
	queued := len(l.pending) - len(l.inflight)
	l.mu.Unlock()
	if l.Sink != nil {
		l.Sink(r)
	}

	if sync {
		l.anchorOne(context.WithoutCancel(ctx), r)
	} else if queued >= l.BatchN {
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
	return r.EvidenceID, nil
}

func (l *Ledger) anchorOne(ctx context.Context, r Record) {
	l.gate.RLock()
	defer l.gate.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, l.Timeout)
	defer cancel()
	block, err := l.Chain.AnchorDecision(ctx, l.Host, r.Hash)
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.inflight, r.Seq)
	if err == nil {
		l.mark(anchor{Seqs: []uint64{r.Seq}, Block: block})
	}
}

// mark requires l.mu.
func (l *Ledger) mark(a anchor) {
	for _, s := range a.Seqs {
		l.anchored[s] = a
		delete(l.pending, s)
	}
	// A lost anchor line only shows up later as a Verify issue; the chain already holds it.
	_ = appendLine(filepath.Join(l.dir, "anchors.jsonl"), a, false)
}

// Flush anchors everything queued: missed sync records one by one, the rest as one Merkle batch.
func (l *Ledger) Flush(ctx context.Context) {
	l.flushMu.Lock()
	defer l.flushMu.Unlock()
	var retry, batch []Record
	l.mu.Lock()
	for _, r := range l.records {
		if _, ok := l.pending[r.Seq]; !ok || l.inflight[r.Seq] {
			continue
		}
		if r.Sync {
			retry = append(retry, r)
			l.inflight[r.Seq] = true
		} else {
			batch = append(batch, r)
		}
	}
	l.mu.Unlock()
	for _, r := range retry {
		l.anchorOne(ctx, r)
	}
	if len(batch) == 0 {
		return
	}
	l.gate.RLock()
	defer l.gate.RUnlock()
	leaves, seqs := make([]string, len(batch)), make([]uint64, len(batch))
	for i, r := range batch {
		leaves[i], seqs[i] = r.Hash, r.Seq
	}
	ctx, cancel := context.WithTimeout(ctx, l.Timeout)
	defer cancel()
	b, err := l.Chain.AnchorBatch(ctx, chainclient.Batch{Root: MerkleRoot(leaves), Count: len(batch),
		First: seqs[0], Last: seqs[len(seqs)-1], Host: l.Host})
	if err != nil {
		return // stays queued, retried on the next tick
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.mark(anchor{Seqs: seqs, Block: b.Block, Batch: b.ID})
}

// Run flushes every interval or when a batch is full.
func (l *Ledger) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-l.wake:
		}
		l.Flush(ctx)
	}
}

// Recent returns up to limit records, newest first.
func (l *Ledger) Recent(limit int) []View {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []View{}
	offline, _ := l.Chain.(interface{ Offline() bool })
	for i := len(l.records) - 1; i >= 0 && len(out) < limit; i-- {
		v := View{Record: l.records[i], Status: "queued"}
		if a, ok := l.anchored[v.Seq]; ok {
			v.Status, v.Block, v.BatchID = "anchored", a.Block, a.Batch
			if offline != nil && offline.Offline() {
				v.Status, v.Block, v.BatchID = "local", 0, 0
			}
		}
		out = append(out, v)
	}
	return out
}

// Queue reports the number of unanchored records and the age of the oldest one.
func (l *Ledger) Queue() (int, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var oldest time.Duration
	for _, t := range l.pending {
		oldest = max(oldest, time.Since(t))
	}
	return len(l.pending), oldest
}

type Issue struct {
	Index int    `json:"index"`
	Issue string `json:"issue"`
}

// Verify re-reads the ledger from disk and compares it with the chain.
func (l *Ledger) Verify(ctx context.Context) (checked int, issues []Issue, err error) {
	l.gate.Lock()
	defer l.gate.Unlock()
	l.mu.Lock()
	records, anchors, err := l.load()
	var head uint64
	if n := len(l.records); n > 0 {
		head = l.records[n-1].Seq
	}
	l.mu.Unlock()
	if err != nil {
		return 0, []Issue{{0, "HASH_MISMATCH: ledger unreadable: " + err.Error()}}, nil
	}
	decisions, batches, err := l.Chain.Anchors(ctx, l.Host)
	if err != nil {
		return 0, nil, err
	}
	issues = []Issue{}
	add := func(i int, format string, a ...any) { issues = append(issues, Issue{i, fmt.Sprintf(format, a...)}) }
	onChain := map[string]bool{}
	for _, d := range decisions {
		onChain[d.Hash] = true
	}
	seen := map[string]bool{}
	members := map[uint64][]string{}
	prev := genesis
	for i, r := range records {
		if r.computeHash() != r.Hash {
			add(i, "HASH_MISMATCH: record %d content does not match its hash", r.Seq)
		}
		if r.PrevHash != prev {
			add(i, "CHAIN_BROKEN: record %d does not link to its predecessor", r.Seq)
		}
		if !authn.VerifyRaw(&l.Key.PublicKey, []byte(r.Hash), r.Signature) {
			add(i, "BAD_SIGNATURE: record %d", r.Seq)
		}
		prev, seen[r.Hash] = r.Hash, true
		if a, ok := anchors[r.Seq]; ok {
			if a.Batch != 0 {
				members[a.Batch] = append(members[a.Batch], r.Hash)
			} else if !onChain[r.Hash] {
				add(i, "ANCHOR_MISMATCH: record %d is not anchored on chain", r.Seq)
			}
		}
	}
	if n := len(records); head > 0 && (n == 0 || records[n-1].Seq < head) {
		add(n, "CHAIN_BROKEN: ledger was truncated after record %d", n)
	}
	for _, d := range decisions {
		if !seen[d.Hash] {
			add(len(records), "ANCHOR_MISMATCH: anchored hash %.10s is missing from the ledger", d.Hash)
		}
	}
	for _, b := range batches {
		got := members[b.ID]
		if len(got) != b.Count || MerkleRoot(got) != b.Root {
			add(len(records), "MERKLE_MISMATCH: batch %d", b.ID)
		}
		delete(members, b.ID)
	}
	unknown := make([]uint64, 0, len(members))
	for id := range members {
		unknown = append(unknown, id)
	}
	slices.Sort(unknown)
	for _, id := range unknown {
		add(len(records), "MERKLE_MISMATCH: batch %d is unknown on chain", id)
	}
	return len(records), issues, nil
}
