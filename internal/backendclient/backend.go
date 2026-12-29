// Package backendclient reaches business data. The gRPC client for proto/backend.proto is not
// implemented yet; Memory is the lab stand-in.
package backendclient

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Row = map[string]any

var (
	ErrNotFound    = errors.New("not found")
	ErrCircuitOpen = errors.New("circuit open")
	ErrUnavailable = errors.New("backend unavailable")
)

// Call carries what the gRPC client would put in metadata.
type Call struct{ Token, RequestID, Actor, ActorName string }

type Backend interface {
	List(ctx context.Context, c Call, typ string) ([]Row, error)
	Get(ctx context.Context, c Call, typ, id string) (Row, error)
	Create(ctx context.Context, c Call, typ string, data Row) (Row, error)
	Update(ctx context.Context, c Call, typ, id string, data Row) (Row, error)
	Delete(ctx context.Context, c Call, typ, id string) (Row, error)
	Transition(ctx context.Context, c Call, typ, id, action string) (Row, error)
	Health(ctx context.Context) error
}

//go:embed seed.json
var seedJSON []byte

var prefixes = map[string]string{"shipment": "SHP-", "order": "PO-", "inventory": "SKU-", "vehicle": "VH-", "supplier": "SUP-"}

type Memory struct {
	mu   sync.Mutex
	data map[string][]Row
}

func NewMemory() (*Memory, error) {
	m := &Memory{}
	return m, json.Unmarshal(seedJSON, &m.data)
}

// clone keeps callers from mutating stored rows (masking edits them).
func clone(r Row) Row {
	raw, _ := json.Marshal(r)
	var out Row
	_ = json.Unmarshal(raw, &out)
	return out
}

func (m *Memory) find(typ, id string) int {
	return slices.IndexFunc(m.data[typ], func(r Row) bool { return r["id"] == id })
}

func (m *Memory) List(_ context.Context, _ Call, typ string) ([]Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Row{}
	for _, r := range m.data[typ] {
		out = append(out, clone(r))
	}
	return out, nil
}

func (m *Memory) Get(_ context.Context, _ Call, typ, id string) (Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := m.find(typ, id); i >= 0 {
		return clone(m.data[typ][i]), nil
	}
	return nil, ErrNotFound
}

func (m *Memory) Create(_ context.Context, c Call, typ string, data Row) (Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	top := 0
	for _, r := range m.data[typ] {
		id, _ := r["id"].(string)
		if n, err := strconv.Atoi(strings.TrimPrefix(id, prefixes[typ])); err == nil && n > top {
			top = n
		}
	}
	row := clone(data)
	row["id"] = fmt.Sprintf("%s%d", prefixes[typ], top+1)
	row["createdBy"] = c.Actor
	m.data[typ] = append(m.data[typ], row)
	return clone(row), nil
}

func (m *Memory) mutate(typ, id string, fn func(Row)) (Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.find(typ, id)
	if i < 0 {
		return nil, ErrNotFound
	}
	fn(m.data[typ][i])
	return clone(m.data[typ][i]), nil
}

func (m *Memory) Update(_ context.Context, _ Call, typ, id string, data Row) (Row, error) {
	return m.mutate(typ, id, func(r Row) {
		for k, v := range data {
			r[k] = v
		}
	})
}

func (m *Memory) Delete(_ context.Context, _ Call, typ, id string) (Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.find(typ, id)
	if i < 0 {
		return nil, ErrNotFound
	}
	row := m.data[typ][i]
	m.data[typ] = slices.Delete(m.data[typ], i, i+1)
	return row, nil
}

func (m *Memory) Transition(_ context.Context, c Call, typ, id, action string) (Row, error) {
	return m.mutate(typ, id, func(r Row) {
		switch action {
		case "approve":
			r["status"], r["approvedBy"] = "APPROVED", c.Actor
		case "dispatch":
			events, _ := r["events"].([]any)
			r["status"] = "IN_TRANSIT"
			r["events"] = append(events, map[string]any{
				"ts": time.Now().UTC().Format("2006-01-02T15:04"), "text": "Dispatched by " + c.ActorName})
		}
	})
}

func (m *Memory) Health(context.Context) error { return nil }
