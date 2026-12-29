package gateway_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gonna/internal/authn"
	"gonna/internal/backendclient"
	"gonna/internal/chainclient"
	"gonna/internal/evidence"
	"gonna/internal/gateway"
	"gonna/internal/observability"
	"gonna/internal/policy"
	"gonna/internal/store"
	"gonna/internal/token"
	bundle "gonna/policy"
)

type flaky struct {
	backendclient.Backend
	down bool
}

func (f *flaky) List(ctx context.Context, c backendclient.Call, t string) ([]backendclient.Row, error) {
	if f.down {
		return nil, errors.New("boom")
	}
	return f.Backend.List(ctx, c, t)
}

type lab struct {
	t       *testing.T
	url     string
	keys    map[string]*ecdsa.PrivateKey
	chain   *chainclient.DevChain
	backend *flaky
	ledger  *evidence.Ledger
	dir     string
}

func ecKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func newLab(t *testing.T, tune func(*gateway.Options)) *lab {
	t.Helper()
	l := &lab{t: t, keys: map[string]*ecdsa.PrivateKey{}, dir: t.TempDir()}
	users, _ := authn.Directory()
	ids := map[string]chainclient.Identity{}
	for _, u := range users {
		k := ecKey()
		l.keys[u.ID] = k
		pub, _ := k.PublicKey.ECDH()
		ids[u.ID] = chainclient.Identity{PubKey: pub.Bytes(), Alg: 1, Exists: true}
	}
	l.chain, _ = chainclient.NewDev("", ids)
	var err error
	if l.ledger, err = evidence.Open(l.dir, "host-1", ecKey(), l.chain); err != nil {
		t.Fatal(err)
	}
	mem, err := backendclient.NewMemory()
	if err != nil {
		t.Fatal(err)
	}
	l.backend = &flaky{Backend: mem}
	engine, _ := policy.Load(bundle.V7)
	opt := gateway.Defaults()
	opt.AllowHourOverride = true // tests pin the hour
	opt.CacheTTL = 50 * time.Millisecond
	opt.Origins = []string{"https://app.lab"}
	opt.GlobalBurst, opt.UserBurst = 1000, 500
	if tune != nil {
		tune(&opt)
	}
	srv, err := gateway.New(opt, gateway.Deps{Engine: engine, Store: store.NewMemory(), Chain: l.chain,
		Backend: &backendclient.Breaker{Next: l.backend, Timeout: time.Second, Threshold: 3, Cooldown: time.Minute},
		Ledger:  l.ledger, Signer: &token.Signer{Key: ecKey(), KID: "k", Issuer: "host-1"},
		Metrics: observability.New(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	l.url = ts.URL
	return l
}

func nonce() string { b := make([]byte, 12); rand.Read(b); return hex.EncodeToString(b) }

func posture(mod ...func(map[string]any)) map[string]any {
	p := map[string]any{"managedDevice": true, "diskEncrypted": true, "osPatched": true, "network": "corp", "mfa": true, "hourOverride": 10}
	for _, m := range mod {
		m(p)
	}
	return p
}

type client struct {
	l         *lab
	token, fp string
	posture   map[string]any
	lastNonce string
}

type reply struct {
	status int
	body   map[string]any
}

func (r reply) code() string { s, _ := r.body["code"].(string); return s }

func (r reply) rows() []any { a, _ := r.body["data"].([]any); return a }

func (r reply) deny() string {
	d, _ := r.body["decision"].(map[string]any)
	return fmt.Sprint(d["denyRules"])
}

func (l *lab) do(method, path string, headers map[string]string, body any) reply {
	l.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, l.url+path, rd)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer res.Body.Close()
	out := reply{status: res.StatusCode, body: map[string]any{}}
	raw, _ := io.ReadAll(res.Body)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			l.t.Fatalf("%s %s: non-JSON body %q", method, path, raw)
		}
	}
	return out
}

func (l *lab) login(user string, p map[string]any) (*client, reply) {
	l.t.Helper()
	c := &client{l: l, fp: strings.Repeat("a", 64), posture: p}
	n, ts := nonce(), time.Now().UnixMilli()
	sig, _ := token.SignRaw(l.keys[user], []byte(fmt.Sprintf("%s|%s|%d|%s", user, n, ts, c.fp)))
	r := l.do("POST", "/auth/login", nil, map[string]any{"userId": user, "nonce": n, "ts": ts, "fp": c.fp,
		"signature": hex.EncodeToString(sig), "posture": p})
	if s, ok := r.body["session"].(map[string]any); ok {
		c.token = s["token"].(string)
	}
	return c, r
}

func (l *lab) must(user string) *client {
	l.t.Helper()
	c, r := l.login(user, posture())
	if r.status != 200 {
		l.t.Fatalf("login %s: %d %v", user, r.status, r.body)
	}
	return c
}

func (c *client) call(method, path string, body any) reply {
	c.l.t.Helper()
	c.lastNonce = nonce()
	return c.send(method, path, c.lastNonce, body)
}

func (c *client) send(method, path, n string, body any) reply {
	c.l.t.Helper()
	p, _ := json.Marshal(c.posture)
	return c.l.do(method, path, map[string]string{"Authorization": "Bearer " + c.token, "X-Nonce": n,
		"X-Timestamp": fmt.Sprint(time.Now().UnixMilli()), "X-Device-Fingerprint": c.fp,
		"X-Device-Posture": base64.StdEncoding.EncodeToString(p)}, body)
}

func expect(t *testing.T, r reply, status int, code string) {
	t.Helper()
	if r.status != status || r.code() != code {
		t.Fatalf("got %d %q %v, want %d %q", r.status, r.code(), r.body, status, code)
	}
}

func TestLogin(t *testing.T) {
	l := newLab(t, nil)
	_, r := l.login("u-mgr", posture())
	expect(t, r, 200, "")
	s := r.body["session"].(map[string]any)
	left := time.Until(time.UnixMilli(int64(s["expiresAt"].(float64))))
	if left < 4*time.Minute || left > 5*time.Minute || s["riskScore"].(float64) != 5 || len(r.body["steps"].([]any)) != 5 {
		t.Fatalf("bad session: %v", r.body)
	}
	if _, ok := s["subject"].(map[string]any)["warehouseIds"].([]any); !ok {
		t.Fatal("warehouseIds must be an array, not null")
	}
	_, r = l.login("u-mgr", posture(func(p map[string]any) {
		p["managedDevice"], p["diskEncrypted"], p["osPatched"], p["network"] = false, false, false, "public"
	}))
	expect(t, r, 403, "POLICY_DENY")
	if !strings.Contains(r.deny(), "abac.high-risk-session") || r.body["evidenceId"] == nil {
		t.Fatal(r.body)
	}
	l.keys["u-fin"] = ecKey()
	_, r = l.login("u-fin", posture())
	expect(t, r, 401, "BAD_SIGNATURE")
	l.keys["u-ghost"] = ecKey()
	_, r = l.login("u-ghost", posture())
	expect(t, r, 401, "UNKNOWN_IDENTITY")
}

func TestLoginRateLimit(t *testing.T) {
	l := newLab(t, func(o *gateway.Options) { o.LoginBurst, o.LoginRate = 2, 0.001 })
	l.must("u-mgr")
	l.must("u-mgr")
	_, r := l.login("u-mgr", posture())
	expect(t, r, 429, "RATE_LIMITED")
}

func TestPipeline(t *testing.T) {
	l := newLab(t, nil)
	c := l.must("u-mgr")
	expect(t, c.call("GET", "/api/shipment", nil), 200, "")
	expect(t, c.send("GET", "/api/shipment", c.lastNonce, nil), 401, "REPLAY_DETECTED")

	other := *c
	other.fp = strings.Repeat("b", 64)
	expect(t, other.call("GET", "/api/shipment", nil), 403, "TOKEN_BINDING_MISMATCH")
	expect(t, c.call("GET", "/api/shipment", nil), 401, "TOKEN_INVALID") // session was killed

	c = l.must("u-mgr")
	expect(t, c.call("POST", "/auth/renew", nil), 200, "")
	expect(t, c.call("POST", "/auth/logout", nil), 200, "")
	expect(t, c.call("GET", "/api/shipment", nil), 401, "TOKEN_INVALID")

	r := l.do("OPTIONS", "/api/shipment", map[string]string{"Origin": "https://app.lab"}, nil)
	if r.status != 204 {
		t.Fatal(r.status)
	}
	expect(t, l.do("GET", "/nope", nil, nil), 404, "NOT_FOUND")
}

func TestExpiryAndShedding(t *testing.T) {
	l := newLab(t, func(o *gateway.Options) { o.TokenTTL = 50 * time.Millisecond })
	c := l.must("u-mgr")
	time.Sleep(80 * time.Millisecond)
	expect(t, c.call("GET", "/api/shipment", nil), 401, "TOKEN_EXPIRED")

	l = newLab(t, func(o *gateway.Options) { o.GlobalBurst, o.GlobalRate = 1, 0.001 })
	l.must("u-mgr")
	_, r := l.login("u-mgr", posture())
	expect(t, r, 503, "LOAD_SHED")
}

func TestDataAndABAC(t *testing.T) {
	l := newLab(t, nil)
	hcm := l.must("u-hcm")
	r := hcm.call("GET", "/api/inventory", nil)
	if len(r.rows()) != 3 || r.body["hidden"].(float64) != 5 {
		t.Fatal(r.body)
	}
	r = hcm.call("PATCH", "/api/inventory/SKU-1002", map[string]any{"qty": 91})
	if !strings.Contains(r.deny(), "abac.hazmat-certification") {
		t.Fatal(r.body)
	}
	expect(t, hcm.call("PATCH", "/api/inventory/SKU-1001", map[string]any{"qty": 430}), 200, "")
	r = hcm.call("POST", "/api/shipment/SHP-2402/dispatch", nil)
	expect(t, r, 403, "POLICY_DENY")
	if !strings.Contains(r.deny(), "abac.hazmat-certification") {
		t.Fatal(r.body)
	}

	disp := l.must("u-disp")
	r = disp.call("GET", "/api/shipment", nil)
	if len(r.rows()) != 7 || r.body["hidden"].(float64) != 1 || r.rows()[0].(map[string]any)["costUSD"] != nil {
		t.Fatal(r.body)
	}
	car := l.must("u-carrier")
	for _, row := range car.call("GET", "/api/shipment", nil).rows() {
		m := row.(map[string]any)
		if m["partnerOrg"] != "VNEXPRESS" || m["valueUSD"] != nil || m["internalNotes"] != nil {
			t.Fatal(m)
		}
	}

	sup := l.must("u-supplier")
	r = sup.call("GET", "/api/order", nil)
	if len(r.rows()) != 4 || r.body["hidden"].(float64) != 3 {
		t.Fatal(r.body)
	}
	expect(t, sup.call("GET", "/api/shipment", nil), 403, "POLICY_DENY")

	fin := l.must("u-fin")
	for path, rule := range map[string]string{
		"/api/order/PO-1001/approve": "abac.approval-limit", "/api/order/PO-1004/approve": "abac.separation-of-duties"} {
		r = fin.call("POST", path, nil)
		expect(t, r, 403, "POLICY_DENY")
		if !strings.Contains(r.deny(), rule) {
			t.Fatal(path, r.body)
		}
	}
	fin.posture = posture(func(p map[string]any) { p["network"] = "public" })
	r = fin.call("GET", "/api/shipment/export", nil)
	if !strings.Contains(r.deny(), "abac.export-public-network") {
		t.Fatal(r.body)
	}
	fin.posture = posture(func(p map[string]any) { p["managedDevice"] = false })
	r = fin.call("GET", "/api/supplier", nil)
	if r.status != 200 || r.rows() == nil || len(r.rows()) != 0 || r.body["hidden"].(float64) != 3 {
		t.Fatal(r.body)
	}

	// Spec §11 says u-mgr can approve PO-1001, but u-mgr created it, so policy v7 denies.
	mgr := l.must("u-mgr")
	r = mgr.call("POST", "/api/order/PO-1001/approve", nil)
	if !strings.Contains(r.deny(), "abac.separation-of-duties") {
		t.Fatal(r.body)
	}
	r = mgr.call("POST", "/api/order/PO-1002/approve", nil)
	expect(t, r, 200, "")
	if r.body["data"].(map[string]any)["approvedBy"] != "u-mgr" {
		t.Fatal(r.body)
	}
	r = mgr.call("POST", "/api/order", map[string]any{"items": "x", "warehouseId": "WH-HCM", "valueUSD": 10})
	expect(t, r, 201, "")
	if r.body["data"].(map[string]any)["id"] != "PO-1008" || r.body["data"].(map[string]any)["createdBy"] != "u-mgr" {
		t.Fatal(r.body)
	}
	// Bypass attempts
	expect(t, mgr.call("PATCH", "/api/order/PO-1008", map[string]any{"status": "APPROVED"}), 400, "BAD_REQUEST")
	expect(t, mgr.call("POST", "/api/order", map[string]any{"status": "APPROVED", "valueUSD": 1}), 400, "BAD_REQUEST")
	expect(t, mgr.call("POST", "/api/order", map[string]any{"valueUSD": "999999999"}), 400, "BAD_REQUEST")
	expect(t, mgr.call("GET", "/api/shipment/SHP-9999", nil), 404, "NOT_FOUND")
	expect(t, mgr.call("DELETE", "/api/order/PO-1008", nil), 200, "")

	hcm.posture = posture(func(p map[string]any) { p["hourOverride"] = 23 })
	r = hcm.call("PATCH", "/api/inventory/SKU-1001", map[string]any{"qty": 1})
	if !strings.Contains(r.deny(), "abac.off-hours-writes") {
		t.Fatal(r.body)
	}
}

func TestAdmin(t *testing.T) {
	l := newLab(t, nil)
	admin, hcm := l.must("u-admin"), l.must("u-hcm")

	admin.posture = posture(func(p map[string]any) { p["mfa"] = false })
	r := admin.call("PATCH", "/api/policy/rules/abac.site-scope", map[string]any{"enabled": false})
	expect(t, r, 403, "POLICY_DENY")
	admin.posture = posture()
	r = admin.call("PATCH", "/api/policy/rules/abac.site-scope", map[string]any{"enabled": false})
	expect(t, r, 200, "")
	if r.body["decision"].(map[string]any)["policyVersion"].(float64) != 8 || r.body["data"].(map[string]any)["version"].(float64) != 8 {
		t.Fatal(r.body)
	}
	if n := len(hcm.call("GET", "/api/inventory", nil).rows()); n != 8 {
		t.Fatal("rule still enforced", n)
	}
	expect(t, admin.call("PATCH", "/api/policy/rules/nope", map[string]any{"enabled": false}), 404, "NOT_FOUND")

	r = admin.call("PATCH", "/api/users/u-hcm", map[string]any{"revoked": true})
	expect(t, r, 200, "")
	expect(t, hcm.call("GET", "/api/inventory", nil), 403, "IDENTITY_REVOKED")
	expect(t, hcm.call("GET", "/api/inventory", nil), 401, "TOKEN_INVALID")
	_, lr := l.login("u-hcm", posture())
	expect(t, lr, 401, "IDENTITY_REVOKED")
	expect(t, admin.call("PATCH", "/api/users/u-hcm", map[string]any{"revoked": false}), 200, "")
	l.must("u-hcm")

	expect(t, admin.call("GET", "/api/users", nil), 200, "")
	expect(t, admin.call("GET", "/api/policy", nil), 200, "")
	r = admin.call("GET", "/api/monitor", nil)
	if r.body["data"].(map[string]any)["breaker"] != "CLOSED" {
		t.Fatal(r.body)
	}
	expect(t, l.must("u-hcm").call("GET", "/api/users", nil), 403, "POLICY_DENY")
}

func TestFailClosedAndBreaker(t *testing.T) {
	l := newLab(t, func(o *gateway.Options) { o.CacheTTL = 200 * time.Millisecond })
	c := l.must("u-mgr")
	expect(t, c.call("GET", "/api/shipment", nil), 200, "")
	l.chain.SetDown(true)
	expect(t, c.call("GET", "/api/shipment", nil), 200, "") // old session lives while cached
	_, r := l.login("u-mgr", posture())
	expect(t, r, 503, "FAIL_CLOSED")
	time.Sleep(250 * time.Millisecond)
	expect(t, c.call("GET", "/api/shipment", nil), 503, "FAIL_CLOSED")
	l.chain.SetDown(false)

	l.backend.down = true
	for range 4 {
		r = c.call("GET", "/api/shipment", nil)
		expect(t, r, 503, "CIRCUIT_OPEN")
	}
	l.backend.down = false
	expect(t, c.call("GET", "/api/shipment", nil), 503, "CIRCUIT_OPEN") // still resting
}

func TestEvidence(t *testing.T) {
	l := newLab(t, nil)
	admin := l.must("u-auditor")
	admin.call("GET", "/api/shipment", nil)
	admin.call("GET", "/api/order", nil)
	admin.call("POST", "/api/order/PO-1001/approve", nil) // DENY, anchored synchronously
	l.ledger.Flush(context.Background())

	verify := func() (bool, string) {
		r := admin.call("GET", "/api/evidence/verify", nil)
		expect(t, r, 200, "")
		d := r.body["data"].(map[string]any)
		return d["ok"].(bool), fmt.Sprint(d["issues"])
	}
	if ok, issues := verify(); !ok {
		t.Fatal(issues)
	}
	r := admin.call("GET", "/api/evidence", nil)
	recs := r.body["data"].(map[string]any)["records"].([]any)
	if !slices.ContainsFunc(recs, func(x any) bool {
		m := x.(map[string]any)
		return m["decision"] == "DENY" && m["status"] == "anchored" && m["block"] != nil
	}) {
		t.Fatal(recs)
	}

	path := filepath.Join(l.dir, "ledger.jsonl")
	orig, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.Replace(orig, []byte(`"decision":"DENY"`), []byte(`"decision":"ALLOW"`), 1), 0o600)
	if ok, issues := verify(); ok || !strings.Contains(issues, "HASH_MISMATCH") {
		t.Fatal(issues)
	}
	lines := bytes.SplitAfter(orig, []byte("\n"))
	os.WriteFile(path, bytes.Join(lines[1:], nil), 0o600)
	if ok, issues := verify(); ok || !strings.Contains(issues, "CHAIN_BROKEN") {
		t.Fatal(issues)
	}
}
