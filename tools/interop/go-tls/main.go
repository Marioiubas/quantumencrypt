// Command go-tls is the Go crypto/tls side of the AegisQ interoperability
// tests (crates/aegisq-bench/tests/interop_go.rs). It is a test helper, not
// a tool: it listens on loopback only.
//
//	go-tls server -cert cert.pem -key key.pem [-groups X25519MLKEM768,X25519]
//	go-tls client -addr 127.0.0.1:PORT -ca cert.pem [-groups X25519MLKEM768]
//
// The server prints "listening ADDR", then echoes one line per connection
// until stdin closes. The client sends "ping", expects it echoed, and prints
// "ok VERSION SUITE". -groups default: Go's own defaults, which from Go 1.24
// include X25519MLKEM768 unless GODEBUG=tlsmlkem=0. Go applies its own
// preference order to the groups given; it only filters by this list.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

var names = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768,
	"X25519":         tls.X25519,
	"secp256r1":      tls.CurveP256,
	"secp384r1":      tls.CurveP384,
}

func groups(list string) ([]tls.CurveID, error) {
	if list == "" {
		return nil, nil
	}
	var out []tls.CurveID
	for _, n := range strings.Split(list, ",") {
		id, ok := names[n]
		if !ok {
			return nil, fmt.Errorf("unknown group %q", n)
		}
		out = append(out, id)
	}
	return out, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "go-tls:", err)
	os.Exit(1)
}

func server(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	cert := fs.String("cert", "", "PEM certificate")
	key := fs.String("key", "", "PEM private key")
	list := fs.String("groups", "", "comma-separated groups (default: Go defaults)")
	fs.Parse(args)
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		fail(err)
	}
	prefs, err := groups(*list)
	if err != nil {
		fail(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, CurvePreferences: prefs, MinVersion: tls.VersionTLS12}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		fail(err)
	}
	fmt.Println("listening", ln.Addr())
	go func() {
		io.Copy(io.Discard, os.Stdin) // the test closes stdin to stop the server
		os.Exit(0)
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			fail(err)
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			line, err := bufio.NewReader(c).ReadString('\n')
			if err == nil {
				c.Write([]byte(line))
			}
		}(c)
	}
}

func client(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	addr := fs.String("addr", "", "host:port")
	ca := fs.String("ca", "", "PEM trust anchor")
	list := fs.String("groups", "", "comma-separated groups (default: Go defaults)")
	fs.Parse(args)
	pem, err := os.ReadFile(*ca)
	if err != nil {
		fail(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fail(fmt.Errorf("no certificate in %s", *ca))
	}
	prefs, err := groups(*list)
	if err != nil {
		fail(err)
	}
	cfg := &tls.Config{RootCAs: roots, ServerName: "localhost", CurvePreferences: prefs, MinVersion: tls.VersionTLS13}
	d := &net.Dialer{Timeout: 10 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", *addr, cfg)
	if err != nil {
		fail(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		fail(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "ping\n" {
		fail(fmt.Errorf("echo: %q, %v", line, err))
	}
	st := c.ConnectionState()
	fmt.Println("ok", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite))
}

func main() {
	if len(os.Args) < 2 {
		fail(fmt.Errorf("usage: go-tls server|client ..."))
	}
	switch os.Args[1] {
	case "server":
		server(os.Args[2:])
	case "client":
		client(os.Args[2:])
	default:
		fail(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}
