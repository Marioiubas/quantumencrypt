package keys

import (
	"crypto/rand"
	"crypto/rsa"
)

const legacyBits = 1024

func newKey(bits int) (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, bits)
}

func newPartnerKey(bits int) (*rsa.PrivateKey, error) {
	// Two levels deep: not followed.
	return newKey(bits)
}

func keys() {
	newKey(legacyBits)
	newKey(2048)
	newPartnerKey(512)
	_ = "newKey(512) is only for tests" // newKey(768)
}
