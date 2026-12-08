// Package pqpilot is the post-quantum pilot: hybrid TLS and ML-KEM key wrapping.
package pqpilot

import (
	"crypto/mlkem"
	"crypto/tls"
)

func NewRecipient() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}
