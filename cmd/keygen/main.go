// Command keygen creates lab identities: one private JWK per user (give it to the front-end)
// and registry.json with the public keys (seed of IdentityRegistry). Never commit the output.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"os"
	"path/filepath"

	"gonna/internal/authn"
)

func main() {
	out := flag.String("out", "keys", "output directory")
	ifMissing := flag.Bool("if-missing", false, "do nothing when the keys already exist")
	shared := flag.Bool("shared", false, "let other users enter the directory (private keys stay 0600)")
	flag.Parse()
	if _, err := os.Stat(filepath.Join(*out, "registry.json")); err == nil {
		if *ifMissing {
			return
		}
		log.Fatalf("%s already has a registry.json; delete the directory to rotate all keys", *out)
	}
	users, err := authn.Directory()
	check(err)
	check(os.MkdirAll(*out, 0o700))
	if *shared {
		check(os.Chmod(*out, 0o755))
	}
	registry := map[string]any{}
	b64 := base64.RawURLEncoding.EncodeToString
	for _, u := range users {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		check(err)
		x, y, d := make([]byte, 32), make([]byte, 32), make([]byte, 32)
		k.X.FillBytes(x)
		k.Y.FillBytes(y)
		k.D.FillBytes(d)
		write(filepath.Join(*out, u.ID+".jwk.json"), map[string]string{"kty": "EC", "crv": "P-256", "x": b64(x), "y": b64(y), "d": b64(d)})
		registry[u.ID] = map[string]any{"alg": 1, "pubKeyHex": "04" + hex.EncodeToString(x) + hex.EncodeToString(y)}
	}
	write(filepath.Join(*out, "registry.json"), registry)
	check(os.Chmod(filepath.Join(*out, "registry.json"), 0o644)) // public keys only
	log.Printf("wrote %d identities to %s", len(users), *out)
}

func write(path string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	check(err)
	check(os.WriteFile(path, raw, 0o600))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
