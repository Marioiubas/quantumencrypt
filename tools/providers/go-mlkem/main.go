// Command go-mlkem is an AegisQ out-of-process provider backed by Go's
// standard crypto/mlkem package. It speaks the provider protocol described
// in docs/PROVIDER_PROTOCOL.md: one JSON request per line on stdin, one JSON
// response per line on stdout.
//
//	aegisq bench kat --provider-cmd tools/providers/go-mlkem/go-mlkem
//
// It only calls crypto/mlkem's public API. Operations that API cannot run
// deterministically, or that need a key form it does not accept, are
// answered "unsupported" with the reason, so AegisQ reports them as skipped:
//
//   - ML-KEM-512: crypto/mlkem implements ML-KEM-768 and ML-KEM-1024 only.
//   - keyGen: decapsulation keys are held in seed form (d || z), so only the
//     encapsulation key is compared (ml_kem_keygen_ek).
//   - encapsulation: Encapsulate draws its own randomness, and this helper
//     uses no other package (later Go versions have a deterministic form for
//     tests in crypto/mlkem/mlkemtest).
//   - decapsulation and the decapsulation key check: keys are imported only
//     from the 64-byte seed, while ACVP vectors give the expanded form.
//   - ML-DSA and SLH-DSA: this helper calls crypto/mlkem only. Go 1.24's
//     standard library has neither; later versions may.
//
// The reasons below are limits of this helper, whatever Go version builds it.
package main

import (
	"bufio"
	"bytes"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
)

// protocolVersion is the provider protocol version this helper speaks.
const protocolVersion = 1

// maxRequestLine bounds one request line. AegisQ's largest requests (SLH-DSA
// signatures and long messages, hex-encoded) are far below this.
const maxRequestLine = 16 << 20

type request struct {
	Protocol int               `json:"protocol"`
	ID       uint64            `json:"id"`
	Op       string            `json:"op"`
	Param    string            `json:"param"`
	Inputs   map[string]string `json:"inputs"`
}

type response struct {
	ID          uint64         `json:"id"`
	OK          *bool          `json:"ok,omitempty"`
	Outputs     map[string]any `json:"outputs,omitempty"`
	Unsupported *bool          `json:"unsupported,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	Error       string         `json:"error,omitempty"`
}

var yes = true

func ok(id uint64, outputs map[string]any) response {
	return response{ID: id, OK: &yes, Outputs: outputs}
}

func unsupported(id uint64, reason string) response {
	return response{ID: id, Unsupported: &yes, Reason: reason}
}

func failure(id uint64, format string, args ...any) response {
	return response{ID: id, Error: fmt.Sprintf(format, args...)}
}

const (
	noMLKEM512 = "ML-KEM-512 is not implemented by Go crypto/mlkem (ML-KEM-768 and ML-KEM-1024 only)"
	seedOnly   = "Go crypto/mlkem imports decapsulation keys only from the 64-byte seed (d || z); ACVP vectors give the expanded form"
	noExpanded = "Go crypto/mlkem holds decapsulation keys in seed form (d || z) and does not expose the expanded dk; see ml_kem_keygen_ek"
	noDetEncap = "Encapsulate draws its own randomness; this helper calls no deterministic encapsulation API"
	noMLDSA    = "this helper calls Go crypto/mlkem only: no ML-DSA"
	noSLHDSA   = "this helper calls Go crypto/mlkem only: no SLH-DSA"
)

// input decodes the hex input key, or explains why it cannot.
func input(r *request, key string) ([]byte, error) {
	s, found := r.Inputs[key]
	if !found {
		return nil, fmt.Errorf("missing input %q", key)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("input %q: %v", key, err)
	}
	return b, nil
}

// encapsulationKey returns the encapsulation key derived from the seed d || z.
func encapsulationKey(param string, d, z []byte) ([]byte, error) {
	if len(d) != 32 || len(z) != 32 {
		return nil, fmt.Errorf("d and z must be 32 bytes each (got %d and %d)", len(d), len(z))
	}
	seed := append(append([]byte{}, d...), z...)
	switch param {
	case "ML-KEM-768":
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	case "ML-KEM-1024":
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	}
	return nil, fmt.Errorf("unexpected parameter set %q", param)
}

// acceptsEncapsulationKey reports whether crypto/mlkem accepts ek; its
// constructors run the FIPS 203 §7.2 length and modulus checks.
func acceptsEncapsulationKey(param string, ek []byte) bool {
	var err error
	switch param {
	case "ML-KEM-768":
		_, err = mlkem.NewEncapsulationKey768(ek)
	case "ML-KEM-1024":
		_, err = mlkem.NewEncapsulationKey1024(ek)
	}
	return err == nil
}

func answer(r *request) response {
	if r.Protocol != protocolVersion {
		return failure(r.ID, "unsupported protocol version %d (this helper speaks %d)", r.Protocol, protocolVersion)
	}
	switch r.Op {
	case "hello":
		return ok(r.ID, map[string]any{"name": "go-mlkem", "about": "Go " + runtime.Version() + " crypto/mlkem"})
	case "ml_dsa_keygen", "ml_dsa_sign", "ml_dsa_verify":
		return unsupported(r.ID, noMLDSA)
	case "slh_dsa_keygen", "slh_dsa_sign", "slh_dsa_verify":
		return unsupported(r.ID, noSLHDSA)
	// These cannot run for any parameter set.
	case "ml_kem_keygen":
		return unsupported(r.ID, noExpanded)
	case "ml_kem_encaps":
		return unsupported(r.ID, noDetEncap)
	case "ml_kem_decaps", "ml_kem_check_dk":
		return unsupported(r.ID, seedOnly)
	case "ml_kem_keygen_ek", "ml_kem_check_ek":
	default:
		return unsupported(r.ID, fmt.Sprintf("operation %q is not known to this helper", r.Op))
	}

	switch r.Param {
	case "ML-KEM-768", "ML-KEM-1024":
	case "ML-KEM-512":
		return unsupported(r.ID, noMLKEM512)
	default:
		return unsupported(r.ID, fmt.Sprintf("parameter set %q is not known to this helper", r.Param))
	}

	switch r.Op {
	case "ml_kem_keygen_ek":
		d, err := input(r, "d")
		if err != nil {
			return failure(r.ID, "%v", err)
		}
		z, err := input(r, "z")
		if err != nil {
			return failure(r.ID, "%v", err)
		}
		ek, err := encapsulationKey(r.Param, d, z)
		if err != nil {
			return failure(r.ID, "%v", err)
		}
		return ok(r.ID, map[string]any{"ek": hex.EncodeToString(ek)})
	case "ml_kem_check_ek":
		ek, err := input(r, "ek")
		if err != nil {
			return failure(r.ID, "%v", err)
		}
		return ok(r.ID, map[string]any{"accepted": acceptsEncapsulationKey(r.Param, ek)})
	}
	return unsupported(r.ID, fmt.Sprintf("operation %q is not known to this helper", r.Op))
}

// decode parses one request strictly: unknown fields and trailing data are
// errors.
func decode(line []byte) (request, error) {
	var r request
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return r, fmt.Errorf("trailing data after the request")
	}
	return r, nil
}

func serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxRequestLine)
	w := bufio.NewWriter(out)
	for sc.Scan() {
		var resp response
		if r, err := decode(sc.Bytes()); err != nil {
			// The id may not be known; AegisQ treats a response to the
			// wrong id as a protocol failure, which is the right outcome.
			resp = failure(r.ID, "malformed request: %v", err)
		} else {
			resp = answer(&r)
		}
		b, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return sc.Err()
}

func main() {
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "usage: go-mlkem (speaks the AegisQ provider protocol on stdin and stdout)")
		os.Exit(2)
	}
	if err := serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "go-mlkem:", err)
		os.Exit(1)
	}
}
