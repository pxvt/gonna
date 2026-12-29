package authn_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"gonna/internal/authn"
)

func TestSignatureVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/signature-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		PublicKeyRawHex string
		Vectors         []struct {
			Name, Message, SignatureHex string
			Valid                       any
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(doc.PublicKeyRawHex)
	pub, err := authn.ParsePublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range doc.Vectors {
		want, ok := v.Valid.(bool)
		if !ok {
			want = false // implementation-defined: this Host rejects upper case
		}
		if got := authn.VerifyRaw(pub, []byte(v.Message), v.SignatureHex); got != want {
			t.Errorf("%s: got %v want %v", v.Name, got, want)
		}
	}
}

func TestRisk(t *testing.T) {
	good := authn.Posture{ManagedDevice: true, DiskEncrypted: true, OSPatched: true, Network: "corp", MFA: true}
	vpn := good
	vpn.Network, vpn.MFA = "vpn", false
	for _, c := range []struct {
		p    authn.Posture
		want int
	}{{good, 5}, {vpn, 20}, {authn.Worst, 100}, {authn.ParseHeader("garbage!"), 100}} {
		if got := c.p.Risk(); got != c.want {
			t.Errorf("risk %+v = %d want %d", c.p, got, c.want)
		}
	}
}
