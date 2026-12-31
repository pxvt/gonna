//go:build integration

// Integration test against a running Host, chain node and Back-end (deploy/chaintest).
package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gonna/internal/chainclient"
	"gonna/internal/token"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

var (
	host = env("HOST_URL", "http://127.0.0.1:8443")
	keys = env("KEYS_DIR", "/shared/keys")
	fp   = strings.Repeat("ab", 32)
)

const posture = `{"managedDevice":true,"diskEncrypted":true,"osPatched":true,"network":"corp","mfa":true}`

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

type reply struct {
	Status   int
	Code     string
	Data     json.RawMessage
	Decision struct{ PolicyVersion int }
	Session  struct{ Token string }
	Header   http.Header
}

func send(t *testing.T, method, path string, headers map[string]string, body any) reply {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, host+path, r)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out reply
	_ = json.NewDecoder(res.Body).Decode(&out)
	out.Status, out.Header = res.StatusCode, res.Header
	return out
}

func privateKey(t *testing.T, user string) *ecdsa.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(keys, user+".jwk.json"))
	if err != nil {
		t.Fatal(err)
	}
	var j struct{ D, X, Y string }
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	num := func(s string) *big.Int {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return new(big.Int).SetBytes(b)
	}
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: num(j.X), Y: num(j.Y)}, D: num(j.D)}
}

func login(t *testing.T, user string) reply {
	t.Helper()
	nonce, ts := randomHex(12), time.Now().UnixMilli()
	msg := fmt.Sprintf("%s|%s|%d|%s", user, nonce, ts, fp)
	sig, err := token.SignRaw(privateKey(t, user), []byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	return send(t, "POST", "/auth/login", map[string]string{"Content-Type": "application/json"}, map[string]any{
		"userId": user, "nonce": nonce, "ts": ts, "fp": fp, "signature": hex.EncodeToString(sig),
		"posture": json.RawMessage(posture)})
}

type client struct{ token string }

func session(t *testing.T, user string) client {
	t.Helper()
	r := login(t, user)
	if r.Status != 200 {
		t.Fatalf("login %s: %d %s", user, r.Status, r.Code)
	}
	return client{r.Session.Token}
}

func (c client) headers(nonce string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + c.token, "Content-Type": "application/json",
		"X-Nonce": nonce, "X-Timestamp": fmt.Sprint(time.Now().UnixMilli()), "X-Device-Fingerprint": fp,
		"X-Device-Posture": base64.StdEncoding.EncodeToString([]byte(posture))}
}

func (c client) do(t *testing.T, method, path string, body any) reply {
	t.Helper()
	return send(t, method, path, c.headers(randomHex(12)), body)
}

func expect(t *testing.T, r reply, status int, code string) {
	t.Helper()
	if r.Status != status || r.Code != code {
		t.Fatalf("got %d %q, want %d %q", r.Status, r.Code, status, code)
	}
}

func deployments(t *testing.T) chainclient.Deployments {
	t.Helper()
	raw, err := os.ReadFile(env("CHAIN_DEPLOYMENTS", "/shared/deployments.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d chainclient.Deployments
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// ethCall reads the chain directly, without going through the Host.
func ethCall(t *testing.T, to, signature string, args []byte) []byte {
	t.Helper()
	node := &chainclient.Node{URL: env("CHAIN_RPC", "http://chain:8545")}
	sel, err := node.Keccak(context.Background(), signature)
	if err != nil {
		t.Fatal(err)
	}
	var out string
	err = node.Call(context.Background(), &out, "eth_call",
		map[string]string{"to": to, "data": "0x" + hex.EncodeToString(append(sel[:4:4], args...))}, "latest")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := hex.DecodeString(strings.TrimPrefix(out, "0x"))
	return b
}

// revokedOnChain: ABI of isRevoked(string) with a short id.
func revokedOnChain(t *testing.T, id string) bool {
	t.Helper()
	args := make([]byte, 96)
	args[31], args[63] = 32, byte(len(id))
	copy(args[64:], id)
	out := ethCall(t, deployments(t).RevocationList, "isRevoked(string)", args)
	return len(out) == 32 && out[31] == 1
}

func policyVersionOnChain(t *testing.T) int {
	t.Helper()
	out := ethCall(t, deployments(t).PolicyContract, "current()", nil)
	if len(out) != 64 {
		t.Fatalf("current() returned %d bytes", len(out))
	}
	return int(out[31])
}

func TestMain(m *testing.M) {
	for range 90 {
		if res, err := http.Get(host + "/healthz"); err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				os.Exit(m.Run())
			}
		}
		time.Sleep(time.Second)
	}
	fmt.Println("Host did not become healthy at", host)
	os.Exit(1)
}

func TestFrontendToBackend(t *testing.T) {
	origin := env("FRONTEND_ORIGIN", "http://localhost:5173")
	pre := send(t, "OPTIONS", "/api/shipment", map[string]string{"Origin": origin}, nil)
	if pre.Status != 204 || pre.Header.Get("Access-Control-Allow-Origin") != origin {
		t.Fatalf("preflight: %d %v", pre.Status, pre.Header)
	}
	c := session(t, "u-disp")
	nonce := randomHex(12)
	list := send(t, "GET", "/api/shipment", c.headers(nonce), nil)
	expect(t, list, 200, "")
	var rows []map[string]any
	if json.Unmarshal(list.Data, &rows); len(rows) == 0 || rows[0]["costUSD"] != nil {
		t.Fatalf("expected masked rows from the Back-end, got %s", list.Data)
	}
	expect(t, send(t, "GET", "/api/shipment", c.headers(nonce), nil), 401, "REPLAY_DETECTED")
}

func TestWriteReachesBackend(t *testing.T) {
	c := session(t, "u-admin")
	expect(t, c.do(t, "PATCH", "/api/inventory/SKU-1001", map[string]any{"qty": 77}), 200, "")
	r := c.do(t, "GET", "/api/inventory/SKU-1001", nil)
	var row struct{ Qty float64 }
	if json.Unmarshal(r.Data, &row); row.Qty != 77 {
		t.Fatalf("qty = %v (%d %s)", row.Qty, r.Status, r.Code)
	}
	expect(t, c.do(t, "GET", "/api/inventory/SKU-0", nil), 404, "NOT_FOUND")
}

func TestRevocationGoesThroughChain(t *testing.T) {
	admin, victim := session(t, "u-admin"), session(t, "u-disp")
	expect(t, admin.do(t, "PATCH", "/api/users/u-disp", map[string]any{"revoked": true}), 200, "")
	if !revokedOnChain(t, "u-disp") {
		t.Fatal("revocation is not on chain")
	}
	expect(t, victim.do(t, "GET", "/api/shipment", nil), 403, "IDENTITY_REVOKED")
	expect(t, login(t, "u-disp"), 401, "IDENTITY_REVOKED")
	expect(t, admin.do(t, "PATCH", "/api/users/u-disp", map[string]any{"revoked": false}), 200, "")
	if revokedOnChain(t, "u-disp") {
		t.Fatal("still revoked on chain")
	}
	session(t, "u-disp")
}

// The Host must obey a revocation it did not make itself.
func TestRevocationMadeDirectlyOnChain(t *testing.T) {
	ctx := context.Background()
	node := &chainclient.Node{URL: env("CHAIN_RPC", "http://chain:8545")}
	var accounts []string
	if err := node.Call(ctx, &accounts, "eth_accounts"); err != nil {
		t.Fatal(err)
	}
	set := func(v byte) {
		// setRevoked(string,bool) with id "u-han"
		sel, err := node.Keccak(ctx, "setRevoked(string,bool)")
		if err != nil {
			t.Fatal(err)
		}
		args := make([]byte, 128)
		args[31], args[63], args[95] = 64, v, 5
		copy(args[96:], "u-han")
		if _, err := node.Send(ctx, accounts[0], deployments(t).RevocationList, append(sel[:4:4], args...)); err != nil {
			t.Fatal(err)
		}
	}
	set(1)
	defer set(0)
	expect(t, login(t, "u-han"), 401, "IDENTITY_REVOKED")
}

func TestPolicyIsPublished(t *testing.T) {
	admin := session(t, "u-admin")
	off := admin.do(t, "PATCH", "/api/policy/rules/abac.export-public-network", map[string]any{"enabled": false})
	expect(t, off, 200, "")
	if got := policyVersionOnChain(t); got != off.Decision.PolicyVersion {
		t.Fatalf("chain has version %d, Host says %d", got, off.Decision.PolicyVersion)
	}
	expect(t, admin.do(t, "PATCH", "/api/policy/rules/abac.export-public-network", map[string]any{"enabled": true}), 200, "")
}

func TestEvidenceIsAnchored(t *testing.T) {
	c := session(t, "u-admin")
	c.do(t, "GET", "/api/shipment", nil) // an ALLOW that goes into a Merkle batch
	deadline := time.Now().Add(20 * time.Second)
	for {
		r := c.do(t, "GET", "/api/evidence", nil)
		expect(t, r, 200, "")
		var data struct{ Records []struct{ Status string } }
		if err := json.Unmarshal(r.Data, &data); err != nil || len(data.Records) == 0 {
			t.Fatalf("no evidence: %v %s", err, r.Data)
		}
		queued := 0
		for _, x := range data.Records[1:] { // [0] is the record of this very listing
			if x.Status != "anchored" {
				queued++
			}
		}
		if queued == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d records never anchored", queued)
		}
		time.Sleep(2 * time.Second)
	}
	r := c.do(t, "GET", "/api/evidence/verify", nil)
	expect(t, r, 200, "")
	var v struct {
		OK      bool
		Checked int
		Issues  []any
	}
	if json.Unmarshal(r.Data, &v); !v.OK || v.Checked == 0 {
		t.Fatalf("verify: %s", r.Data)
	}
}
