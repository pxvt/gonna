// Package token issues and verifies ES256 JWTs (appendix §D).
package token

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

type Confirmation struct {
	FPH string `json:"fph"`
}

type Claims struct {
	Iss  string       `json:"iss"`
	Sub  string       `json:"sub"`
	Sid  string       `json:"sid"`
	Jti  string       `json:"jti"`
	Iat  int64        `json:"iat"`
	Exp  int64        `json:"exp"`
	Cnf  Confirmation `json:"cnf"`
	Role string       `json:"role"`
	Org  string       `json:"org"`
	Risk int          `json:"risk"`
}

type Signer struct {
	Key    *ecdsa.PrivateKey
	KID    string
	Issuer string
}

var b64 = base64.RawURLEncoding

// SignRaw returns the 64-byte r||s signature over SHA-256(msg).
func SignRaw(key *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

func (s *Signer) Issue(c Claims) (string, error) {
	c.Iss = s.Issuer
	head, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": s.KID})
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(head) + "." + b64.EncodeToString(body)
	sig, err := SignRaw(s.Key, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

var ErrInvalid = errors.New("invalid token")

func (s *Signer) Verify(tok string, now time.Time) (Claims, error) {
	c, kid, err := VerifyWithKey(&s.Key.PublicKey, tok, now)
	if err != nil || kid != s.KID || c.Iss != s.Issuer {
		return Claims{}, ErrInvalid
	}
	return c, nil
}

// VerifyWithKey checks signature and expiry with only the public key (what a Back-end does).
func VerifyWithKey(pub *ecdsa.PublicKey, tok string, now time.Time) (Claims, string, error) {
	var c Claims
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return c, "", ErrInvalid
	}
	head, err1 := b64.DecodeString(parts[0])
	body, err2 := b64.DecodeString(parts[1])
	sig, err3 := b64.DecodeString(parts[2])
	var h struct{ Alg, Kid string }
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 ||
		json.Unmarshal(head, &h) != nil || h.Alg != "ES256" {
		return c, "", ErrInvalid
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return c, "", ErrInvalid
	}
	if json.Unmarshal(body, &c) != nil || now.Unix() >= c.Exp {
		return c, "", ErrInvalid
	}
	return c, h.Kid, nil
}

// LoadKey reads an EC P-256 private key in PEM form. With create=true a missing file is generated (lab only).
func LoadKey(path string, create bool) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		return key, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s: not a PEM file", path)
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%s: key is not P-256", path)
	}
	return key, nil
}

// PublicPEM is what the Back-end receives as TOKEN_PUBKEY.
func PublicPEM(key *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}
