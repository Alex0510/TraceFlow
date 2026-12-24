package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// echoServer accepts one connection and echoes everything back.
func echoServer(t *testing.T) (addr string, done chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	done = make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	return ln.Addr().String(), done
}

func mustDialer(t *testing.T, cfg engineConfig) *upstreamDialer {
	t.Helper()
	d, err := newUpstreamDialer(cfg)
	if err != nil {
		t.Fatalf("newUpstreamDialer(%+v): %v", cfg, err)
	}
	return d
}

func roundTrip(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

// fakeSocks5 runs a one-shot SOCKS5 server. It records what the client sent
// and then echoes tunneled data. replyATYP selects the BND.ADDR form.
func fakeSocks5(t *testing.T, wantUser, wantPass string, replyATYP byte, rep byte) (addr string, got chan map[string]any) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got = make(chan map[string]any, 1)
	go func() {
		info := map[string]any{}
		defer func() { got <- info }()
		conn, err := ln.Accept()
		if err != nil {
			info["err"] = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		read := func(n int) ([]byte, error) {
			b := make([]byte, n)
			_, err := io.ReadFull(conn, b)
			return b, err
		}
		head, err := read(2)
		if err != nil || head[0] != 0x05 {
			info["err"] = fmt.Errorf("greeting head %v err %v", head, err)
			return
		}
		methods, err := read(int(head[1]))
		if err != nil {
			info["err"] = err
			return
		}
		info["methods"] = append([]byte(nil), methods...)
		if wantUser != "" {
			if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
				info["err"] = err
				return
			}
			authHead, err := read(2)
			if err != nil || authHead[0] != 0x01 {
				info["err"] = fmt.Errorf("auth head %v err %v", authHead, err)
				return
			}
			user, err := read(int(authHead[1]))
			if err != nil {
				info["err"] = err
				return
			}
			plen, err := read(1)
			if err != nil {
				info["err"] = err
				return
			}
			pass, err := read(int(plen[0]))
			if err != nil {
				info["err"] = err
				return
			}
			info["user"] = string(user)
			info["pass"] = string(pass)
			status := byte(0x00)
			if string(user) != wantUser || string(pass) != wantPass {
				status = 0x01
			}
			if _, err := conn.Write([]byte{0x01, status}); err != nil {
				info["err"] = err
				return
			}
			if status != 0 {
				return
			}
		} else {
			if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
				info["err"] = err
				return
			}
		}
		req, err := read(4)
		if err != nil {
			info["err"] = err
			return
		}
		info["cmd"] = req[1]
		info["atyp"] = req[3]
		switch req[3] {
		case 0x01:
			b, err := read(4)
			if err != nil {
				info["err"] = err
				return
			}
			info["host"] = net.IP(b).String()
		case 0x03:
			l, err := read(1)
			if err != nil {
				info["err"] = err
				return
			}
			b, err := read(int(l[0]))
			if err != nil {
				info["err"] = err
				return
			}
			info["host"] = string(b)
		case 0x04:
			b, err := read(16)
			if err != nil {
				info["err"] = err
				return
			}
			info["host"] = net.IP(b).String()
		default:
			info["err"] = fmt.Errorf("unknown atyp %d", req[3])
			return
		}
		portBytes, err := read(2)
		if err != nil {
			info["err"] = err
			return
		}
		info["port"] = int(binary.BigEndian.Uint16(portBytes))

		reply := []byte{0x05, rep, 0x00, replyATYP}
		switch replyATYP {
		case 0x01:
			reply = append(reply, 127, 0, 0, 1)
		case 0x03:
			reply = append(reply, byte(len("localhost")))
			reply = append(reply, "localhost"...)
		case 0x04:
			reply = append(reply, net.ParseIP("::1").To16()...)
		}
		reply = binary.BigEndian.AppendUint16(reply, 1080)
		if _, err := conn.Write(reply); err != nil {
			info["err"] = err
			return
		}
		if rep != 0x00 {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		_, _ = io.Copy(conn, conn) // echo tunneled data
	}()
	return ln.Addr().String(), got
}

func TestSocks5AuthDomainAndForwarding(t *testing.T) {
	// BND.ADDR as a domain name exercises the variable-length reply parsing.
	addr, got := fakeSocks5(t, "alice", "s3cret", 0x03, 0x00)
	d := mustDialer(t, engineConfig{UpstreamURL: "socks5://alice:s3cret@" + addr})
	conn, err := d.dialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("dialContext: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn, "ping-through-socks5")
	_ = conn.Close()

	info := <-got
	if err, ok := info["err"]; ok {
		t.Fatalf("fake socks5: %v", err)
	}
	if info["user"] != "alice" || info["pass"] != "s3cret" {
		t.Fatalf("auth = %v/%v, want alice/s3cret", info["user"], info["pass"])
	}
	if info["atyp"] != byte(0x03) {
		t.Fatalf("atyp = %v, want domain (0x03) for remote resolution", info["atyp"])
	}
	if info["host"] != "example.com" || info["port"] != 443 {
		t.Fatalf("target = %v:%v, want example.com:443", info["host"], info["port"])
	}
}

func TestSocks5NoAuthIPTarget(t *testing.T) {
	addr, got := fakeSocks5(t, "", "", 0x01, 0x00)
	d := mustDialer(t, engineConfig{UpstreamURL: "socks5://" + addr})
	conn, err := d.dialContext(context.Background(), "tcp", "203.0.113.7:8443")
	if err != nil {
		t.Fatalf("dialContext: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn, "ip-target")
	_ = conn.Close()

	info := <-got
	if err, ok := info["err"]; ok {
		t.Fatalf("fake socks5: %v", err)
	}
	if info["atyp"] != byte(0x01) || info["host"] != "203.0.113.7" || info["port"] != 8443 {
		t.Fatalf("target atyp=%v %v:%v, want IPv4 203.0.113.7:8443", info["atyp"], info["host"], info["port"])
	}
}

func TestSocks5ReplyFailure(t *testing.T) {
	addr, got := fakeSocks5(t, "", "", 0x04, 0x05) // connection refused, IPv6 BND
	d := mustDialer(t, engineConfig{UpstreamURL: "socks5://" + addr})
	_, err := d.dialContext(context.Background(), "tcp", "example.com:443")
	if err == nil || !strings.Contains(err.Error(), "REP=5") {
		t.Fatalf("err = %v, want REP=5 failure", err)
	}
	<-got
}

// fakeConnectProxy is a one-shot HTTP CONNECT proxy. It writes the 200
// response and first payload bytes in a single Write so the client must not
// drop bytes buffered past the headers, then echoes.
func fakeConnectProxy(t *testing.T, status int) (addr string, got chan map[string]any) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got = make(chan map[string]any, 1)
	go func() {
		info := map[string]any{}
		defer func() { got <- info }()
		conn, err := ln.Accept()
		if err != nil {
			info["err"] = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			info["err"] = err
			return
		}
		info["method"] = req.Method
		info["host"] = req.Host
		info["uri"] = req.RequestURI
		info["proxyAuth"] = req.Header.Get("Proxy-Authorization")
		if status != 200 {
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d Forbidden\r\nContent-Length: 0\r\n\r\n", status)
			return
		}
		if _, err := io.WriteString(conn,
			"HTTP/1.1 200 Connection Established\r\nProxy-Agent: fake\r\n\r\nHELLO"); err != nil {
			info["err"] = err
			return
		}
		_ = conn.SetDeadline(time.Time{})
		_, _ = io.Copy(conn, conn)
	}()
	return ln.Addr().String(), got
}

func TestHTTPConnectAuthBufferedBytesAndForwarding(t *testing.T) {
	addr, got := fakeConnectProxy(t, 200)
	d := mustDialer(t, engineConfig{UpstreamURL: "http://bob:hunter2@" + addr})
	conn, err := d.dialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("dialContext: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	hello := make([]byte, 5)
	if _, err := io.ReadFull(conn, hello); err != nil {
		t.Fatalf("read buffered payload: %v", err)
	}
	if string(hello) != "HELLO" {
		t.Fatalf("buffered payload = %q, want HELLO (bytes past headers must not be dropped)", hello)
	}
	roundTrip(t, conn, "after-connect")
	_ = conn.Close()

	info := <-got
	if err, ok := info["err"]; ok {
		t.Fatalf("fake connect proxy: %v", err)
	}
	if info["method"] != "CONNECT" || info["host"] != "example.com:443" || info["uri"] != "example.com:443" {
		t.Fatalf("request = %v %v host=%v", info["method"], info["uri"], info["host"])
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:hunter2"))
	if info["proxyAuth"] != wantAuth {
		t.Fatalf("Proxy-Authorization = %q, want %q", info["proxyAuth"], wantAuth)
	}
}

func TestHTTPConnectNon200(t *testing.T) {
	addr, got := fakeConnectProxy(t, 403)
	d := mustDialer(t, engineConfig{UpstreamURL: "http://bob:hunter2@" + addr})
	_, err := d.dialContext(context.Background(), "tcp", "example.com:443")
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want 403 failure", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error leaks password: %v", err)
	}
	<-got
}

func TestHTTPSConnectUpstream(t *testing.T) {
	var gotAuth string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Proxy-Authorization")
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\nHELLO")
		_ = rw.Flush()
		_, _ = io.Copy(conn, conn)
	}))
	srv.StartTLS()
	defer srv.Close()

	proxyAddr := strings.TrimPrefix(srv.URL, "https://") // 127.0.0.1:port, IP-literal host
	d := mustDialer(t, engineConfig{UpstreamURL: "https://carol:pw@" + proxyAddr})
	// Trust the test proxy's certificate; production uses system roots.
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	d.upstreamTLSConfig = &tls.Config{RootCAs: pool}

	conn, err := d.dialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("dialContext via https upstream: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	hello := make([]byte, 5)
	if _, err := io.ReadFull(conn, hello); err != nil || string(hello) != "HELLO" {
		t.Fatalf("buffered payload = %q err %v", hello, err)
	}
	roundTrip(t, conn, "tls-tunnel")
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("carol:pw"))
	if gotAuth != wantAuth {
		t.Fatalf("Proxy-Authorization = %q, want %q", gotAuth, wantAuth)
	}
}

func TestDirectSuffixMatching(t *testing.T) {
	d := mustDialer(t, engineConfig{
		UpstreamURL:    "socks5://127.0.0.1:1080",
		DirectSuffixes: []string{"Example.COM", ".internal.example.org", "localhost", "", "  "},
	})
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"EXAMPLE.com", true},
		{"api.example.com", true},
		{"deep.api.example.com", true},
		{"example.com.", true},
		{"evil-example.com", false},
		{"example.com.evil.com", false},
		{"internal.example.org", true},
		{"svc.internal.example.org", true},
		{"example.org", false},
		{"localhost", true},
		{"sub.localhost", true},
		{"notlocalhost", false},
		{"127.0.0.1", false},
	}
	for _, c := range cases {
		if got := d.shouldDirect(c.host); got != c.want {
			t.Errorf("shouldDirect(%q) = %v, want %v", c.host, got, c.want)
		}
	}

	// No upstream configured: everything is direct.
	direct := mustDialer(t, engineConfig{})
	if !direct.shouldDirect("anything.example") {
		t.Error("no upstream: shouldDirect should always be true")
	}
	if direct.redacted() != "direct" {
		t.Errorf("redacted = %q, want direct", direct.redacted())
	}
}

func TestDirectSuffixBypassesUpstream(t *testing.T) {
	echoAddr, _ := echoServer(t)
	// Upstream points at a dead port; the direct suffix must bypass it.
	d := mustDialer(t, engineConfig{
		UpstreamURL:    "socks5://127.0.0.1:1",
		DirectSuffixes: []string{"127.0.0.1"},
	})
	conn, err := d.dialContext(context.Background(), "tcp", echoAddr)
	if err != nil {
		t.Fatalf("dialContext direct: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn, "direct-echo")
}

func TestParseEngineConfig(t *testing.T) {
	cfg, err := parseEngineConfig("")
	if err != nil || cfg.UpstreamURL != "" || cfg.LogPath != "" || cfg.DirectSuffixes != nil {
		t.Fatalf("empty JSON: cfg=%+v err=%v", cfg, err)
	}
	cfg, err = parseEngineConfig(`{"upstreamURL":"socks5://u:p@127.0.0.1:1080","directSuffixes":["example.com"],"logPath":"/tmp/x.log"}`)
	if err != nil {
		t.Fatalf("valid JSON: %v", err)
	}
	if cfg.UpstreamURL != "socks5://u:p@127.0.0.1:1080" || cfg.LogPath != "/tmp/x.log" ||
		len(cfg.DirectSuffixes) != 1 || cfg.DirectSuffixes[0] != "example.com" {
		t.Fatalf("valid JSON decoded wrong: %+v", cfg)
	}

	bad := []struct {
		name string
		json string
	}{
		{"not json", `{`},
		{"wrong type", `{"upstreamURL":42}`},
		{"unsupported scheme", `{"upstreamURL":"ftp://127.0.0.1:21"}`},
		{"missing scheme", `{"upstreamURL":"127.0.0.1:1080"}`},
		{"missing host", `{"upstreamURL":"socks5://:1080"}`},
		{"missing port", `{"upstreamURL":"socks5://127.0.0.1"}`},
		{"port zero", `{"upstreamURL":"http://127.0.0.1:0"}`},
		{"port too large", `{"upstreamURL":"http://127.0.0.1:65536"}`},
		{"port not numeric", `{"upstreamURL":"http://127.0.0.1:abc"}`},
		{"empty username", `{"upstreamURL":"socks5://:pw@127.0.0.1:1080"}`},
		{"unexpected path", `{"upstreamURL":"http://127.0.0.1:8080/proxy"}`},
	}
	for _, c := range bad {
		if _, err := parseEngineConfig(c.json); err == nil {
			t.Errorf("%s: parseEngineConfig(%s) succeeded, want error", c.name, c.json)
		}
	}

	// Errors and log descriptions must never contain the password.
	_, err = parseEngineConfig(`{"upstreamURL":"ftp://user:topsecret@127.0.0.1:21"}`)
	if err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("scheme error = %v, must not leak password", err)
	}
	d := mustDialer(t, engineConfig{UpstreamURL: "socks5://user:topsecret@127.0.0.1:1080"})
	if strings.Contains(d.redacted(), "topsecret") || strings.Contains(d.redacted(), "user") {
		t.Fatalf("redacted() leaks credentials: %q", d.redacted())
	}
	if d.redacted() != "socks5://127.0.0.1:1080" {
		t.Fatalf("redacted() = %q", d.redacted())
	}
}

func TestMalformedLeaf(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "leaf test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatalf("original certificate should parse: %v", err)
	}

	leaf, err := malformedLeaf(der)
	if err != nil {
		t.Fatalf("malformedLeaf: %v", err)
	}
	if _, err := x509.ParseCertificate(leaf); err == nil {
		t.Fatal("x509.ParseCertificate(malformed leaf) succeeded, want error")
	}

	// The malformed leaf's outer SEQUENCE must contain exactly one element,
	// byte-identical to the original TBSCertificate.
	originalTBS := firstElement(t, der)
	leafTBS := firstElement(t, leaf)
	if string(leafTBS) != string(originalTBS) {
		t.Fatal("malformed leaf element differs from original TBSCertificate")
	}
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(leaf, &outer)
	if err != nil || len(rest) != 0 {
		t.Fatalf("unmarshal malformed leaf: rest=%d err=%v", len(rest), err)
	}
	var elem asn1.RawValue
	rest, err = asn1.Unmarshal(outer.Bytes, &elem)
	if err != nil {
		t.Fatalf("unmarshal inner element: %v", err)
	}
	if len(rest) != 0 {
		t.Fatalf("malformed leaf has %d extra element(s) after TBSCertificate", len(rest))
	}
}

// firstElement returns the FullBytes of the first element inside a DER SEQUENCE.
func firstElement(t *testing.T, der []byte) []byte {
	t.Helper()
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		t.Fatalf("unmarshal outer: %v", err)
	}
	var elem asn1.RawValue
	if _, err := asn1.Unmarshal(outer.Bytes, &elem); err != nil {
		t.Fatalf("unmarshal first element: %v", err)
	}
	return elem.FullBytes
}

// forwardingConnectProxy is an HTTP CONNECT proxy that actually dials the
// requested target, for end-to-end wiring tests.
func forwardingConnectProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				target, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer target.Close()
				if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				client := net.Conn(conn)
				if br.Buffered() > 0 {
					prefix := make([]byte, br.Buffered())
					if _, err := io.ReadFull(br, prefix); err != nil {
						return
					}
					client = &prefixConn{Conn: conn, prefix: prefix}
				}
				go func() {
					_, _ = io.Copy(target, client)
					_ = target.Close()
				}()
				_, _ = io.Copy(client, target)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// TestUpstreamWiring exercises all three dial sites through an upstream
// CONNECT proxy: chain fetching, the replaying Transport, and CONNECT
// passthrough tunnels.
func TestUpstreamWiring(t *testing.T) {
	upstreamAddr := forwardingConnectProxy(t)
	cfg := engineConfig{UpstreamURL: "http://" + upstreamAddr}

	// 1. fetchChain through the upstream.
	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsOrigin.Close()
	originAddr := strings.TrimPrefix(tlsOrigin.URL, "https://")
	host, port, err := net.SplitHostPort(originAddr)
	if err != nil {
		t.Fatal(err)
	}
	chains := newChainCache(mustDialer(t, cfg))
	chain, err := chains.get(host, port)
	if err != nil {
		t.Fatalf("chain fetch via upstream: %v", err)
	}
	if len(chain) == 0 {
		t.Fatal("chain fetch via upstream returned no certificates")
	}
	if _, err := x509.ParseCertificate(chain[0]); err != nil {
		t.Fatalf("fetched leaf does not parse: %v", err)
	}

	// 2+3. Full proxy with the upstream configured.
	captures.clear()
	const testPort = 18454
	if err := startMitm(testPort, cfg); err != nil {
		t.Fatalf("startMitm with upstream: %v", err)
	}
	defer stopMitm()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	proxyURL := "http://127.0.0.1:18454"
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(mustParseURL(t, proxyURL))},
	}
	resp, err := client.Get(origin.URL + "/get")
	if err != nil {
		t.Fatalf("GET via mitm+upstream: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "origin-ok" {
		t.Fatalf("GET via mitm+upstream = %d %q", resp.StatusCode, body)
	}

	// CONNECT to a non-443 port takes the tunnel path, also via upstream.
	echoAddr, _ := echoServer(t)
	raw, err := net.DialTimeout("tcp", "127.0.0.1:18454", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(raw)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("tunnel CONNECT status = %q err %v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	if _, err := io.WriteString(raw, "tunnel-echo"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("tunnel-echo"))
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "tunnel-echo" {
		t.Fatalf("tunnel echo = %q err %v", buf, err)
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
