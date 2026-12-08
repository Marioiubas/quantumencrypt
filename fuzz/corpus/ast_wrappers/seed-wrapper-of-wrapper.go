package a
const b = 1024
func k(bits int) { rsa.GenerateKey(rand.Reader, bits) }
func o(x int) { k(x) }
func f(bits ...int) { k(b); o(512); k(bits...) }
