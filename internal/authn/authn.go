// Package authn verifies ES256-RAW signatures, scores device posture and holds the attribute directory.
package authn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"

	"gonna/internal/policy"
)

//go:embed directory.json
var directoryJSON []byte

// Directory returns the subject attribute store, in seed order.
func Directory() ([]policy.Subject, error) {
	var s []policy.Subject
	if err := json.Unmarshal(directoryJSON, &s); err != nil {
		return nil, err
	}
	for i := range s {
		s[i] = s[i].Normalize()
	}
	return s, nil
}

// ParsePublicKey parses a 65-byte uncompressed P-256 point (0x04 || X || Y).
func ParsePublicKey(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) != 65 || b[0] != 4 {
		return nil, errors.New("bad P-256 key")
	}
	k := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(b[1:33]), Y: new(big.Int).SetBytes(b[33:])}
	if _, err := k.ECDH(); err != nil { // rejects points that are not on the curve
		return nil, err
	}
	return k, nil
}

// VerifyRaw checks a raw r||s signature given as lower-case hex (DER and upper case are rejected).
func VerifyRaw(pub *ecdsa.PublicKey, msg []byte, sigHex string) bool {
	if len(sigHex) != 128 || strings.ToLower(sigHex) != sigHex {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	h := sha256.Sum256(msg)
	return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

type Posture struct {
	ManagedDevice bool   `json:"managedDevice"`
	DiskEncrypted bool   `json:"diskEncrypted"`
	OSPatched     bool   `json:"osPatched"`
	Network       string `json:"network"`
	MFA           bool   `json:"mfa"`
	HourOverride  *int   `json:"hourOverride"`
}

// Worst is assumed when the client sends no usable posture (fail closed).
var Worst = Posture{Network: "public"}

func (p Posture) sanitize() Posture {
	if p.Network != "corp" && p.Network != "vpn" {
		p.Network = "public"
	}
	return p
}

// ParseHeader decodes X-Device-Posture.
func ParseHeader(h string) Posture {
	raw, err := base64.StdEncoding.DecodeString(h)
	if err != nil {
		return Worst
	}
	var p Posture
	if json.Unmarshal(raw, &p) != nil {
		return Worst
	}
	return p.sanitize()
}

// Risk recomputes the score with the front-end formula (spec §2.4).
func (p Posture) Risk() int {
	p = p.sanitize()
	score := 5
	add := func(c bool, n int) {
		if c {
			score += n
		}
	}
	add(!p.ManagedDevice, 30)
	add(!p.DiskEncrypted, 15)
	add(!p.OSPatched, 15)
	add(p.Network == "vpn", 5)
	add(p.Network == "public", 25)
	add(!p.MFA, 10)
	return min(score, 100)
}

// Env builds the policy environment; hour comes from the server unless the lab override is enabled.
func (p Posture) Env(serverHour int, allowOverride bool) policy.Env {
	p = p.sanitize()
	if allowOverride && p.HourOverride != nil && *p.HourOverride >= 0 && *p.HourOverride <= 23 {
		serverHour = *p.HourOverride
	}
	return policy.Env{Hour: serverHour, Network: p.Network, MFA: p.MFA, RiskScore: p.Risk(),
		DeviceTrusted: p.ManagedDevice && p.DiskEncrypted && p.OSPatched}
}
