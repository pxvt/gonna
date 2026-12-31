package chainclient

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
)

// Just enough of the Solidity ABI for the calls this package makes.

type word = [32]byte

func uintWord(v uint64) (w word) {
	binary.BigEndian.PutUint64(w[24:], v)
	return
}

func boolWord(b bool) word {
	if b {
		return uintWord(1)
	}
	return word{}
}

func padded(b []byte) []byte {
	out := uintWord(uint64(len(b)))
	p := make([]byte, (len(b)+31)/32*32)
	copy(p, b)
	return append(out[:], p...)
}

// encodeArgs supports string, []byte, []word (dynamic) and word (static).
func encodeArgs(args ...any) []byte {
	var head, tail []byte
	for _, a := range args {
		var dyn []byte
		switch v := a.(type) {
		case word:
			head = append(head, v[:]...)
			continue
		case string:
			dyn = padded([]byte(v))
		case []byte:
			dyn = padded(v)
		case []word:
			n := uintWord(uint64(len(v)))
			dyn = append(dyn, n[:]...)
			for _, w := range v {
				dyn = append(dyn, w[:]...)
			}
		default:
			panic("abi: unsupported type")
		}
		off := uintWord(uint64(32*len(args) + len(tail)))
		head = append(head, off[:]...)
		tail = append(tail, dyn...)
	}
	return append(head, tail...)
}

var errABI = errors.New("chain: malformed ABI data")

func fromHex(s string) ([]byte, error) { return hex.DecodeString(strings.TrimPrefix(s, "0x")) }
func toHex(b []byte) string            { return "0x" + hex.EncodeToString(b) }

type words []byte

func (w words) at(i int) (out word, err error) {
	if i < 0 || len(w) < 32*(i+1) {
		return out, errABI
	}
	copy(out[:], w[32*i:])
	return out, nil
}

func (w words) uint(i int) (uint64, error) {
	x, err := w.at(i)
	return binary.BigEndian.Uint64(x[24:]), err
}

// dynamic returns the length and the data of the dynamic value whose offset sits in word i.
func (w words) dynamic(i, unit int) (int, []byte, error) {
	off, err := w.uint(i)
	if err != nil || off > uint64(len(w)) || off%32 != 0 {
		return 0, nil, errABI
	}
	n, err := w[off:].uint(0)
	if err != nil || n > uint64(len(w)) || uint64(len(w)) < off+32+n*uint64(unit) {
		return 0, nil, errABI
	}
	return int(n), w[off+32 : off+32+n*uint64(unit)], nil
}
