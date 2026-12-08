package signer

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

const keyBits = 1024

// NewKey must be replaced: rsa.GenerateKey(rand.Reader, 4096) is the target.
func NewKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(
		rand.Reader,
		keyBits,
	)
}

func Digest(b []byte) [32]byte {
	return sha256.Sum256(b)
}
