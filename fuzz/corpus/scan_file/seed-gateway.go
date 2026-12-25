// Package interbank exchanges settlement files with correspondent banks.
package interbank

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
)

// SessionKey performs the classical ECDH handshake used by the settlement link.
func SessionKey(peer *ecdh.PublicKey) ([]byte, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(peer)
}

// WrapFileKey wraps a per-file AES key for a correspondent bank.
func WrapFileKey(pub *rsa.PublicKey, fileKey []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, fileKey, nil)
}

// TLSConfig for the SWIFT-style messaging link.
func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}
