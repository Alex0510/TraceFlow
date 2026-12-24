package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// engineConfig is the configuration handed over from the Swift side as JSON.
// The JSON field names are part of the contract with Swift; do not rename them.
type engineConfig struct {
	// UpstreamURL is an optional upstream proxy:
	// socks5://[user:pass@]host:port, http://[user:pass@]host:port or
	// https://[user:pass@]host:port. Empty means dial origins directly.
	UpstreamURL string `json:"upstreamURL"`
	// DirectSuffixes lists host suffixes that bypass the upstream proxy and
	// are dialed directly (e.g. "example.com" matches "example.com" and
	// "api.example.com", but not "evil-example.com").
	DirectSuffixes []string `json:"directSuffixes"`
	// LogPath, when non-empty, is where logf output is appended.
	LogPath string `json:"logPath"`
}

// parseEngineConfig parses the JSON config from Swift. An empty (or
// whitespace-only) string yields the zero config: direct dialing, no log file.
// The upstream URL is validated here so a bad config fails before start.
// Returned errors never contain the upstream credentials.
func parseEngineConfig(raw string) (engineConfig, error) {
	var cfg engineConfig
	if strings.TrimSpace(raw) == "" {
		return cfg, nil
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		// Return whatever was decoded (notably logPath) so the caller can
		// still log the failure to the requested file.
		return cfg, fmt.Errorf("parse engine config: %w", err)
	}
	if _, err := parseUpstreamURL(cfg.UpstreamURL); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// parseUpstreamURL validates an upstream proxy URL. It returns (nil, nil) for
// an empty URL (direct dialing). Errors deliberately do not embed the raw URL
// because url.Parse errors would leak any embedded password into logs.
func parseUpstreamURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("upstreamURL: invalid URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "http", "https":
		u.Scheme = strings.ToLower(u.Scheme)
	default:
		return nil, fmt.Errorf("upstreamURL: unsupported scheme %q (want socks5, http or https)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("upstreamURL: missing host")
	}
	portStr := u.Port()
	if portStr == "" {
		return nil, errors.New("upstreamURL: missing port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("upstreamURL: invalid port %q", portStr)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("upstreamURL: unexpected path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("upstreamURL: unexpected query or fragment")
	}
	if u.User != nil {
		if u.User.Username() == "" {
			return nil, errors.New("upstreamURL: empty username")
		}
		if u.Scheme == "socks5" {
			// RFC 1929 length fields are a single byte each.
			if len(u.User.Username()) > 255 {
				return nil, errors.New("upstreamURL: socks5 username longer than 255 bytes")
			}
			if pw, _ := u.User.Password(); len(pw) > 255 {
				return nil, errors.New("upstreamURL: socks5 password longer than 255 bytes")
			}
		}
	}
	return u, nil
}

// upstreamDialer is the single dialer used for every outbound connection the
// engine makes: fetching origin certificate chains, the http.Transport that
// replays MITM'd requests, and CONNECT passthrough tunnels. It either dials
// directly or chains through the configured upstream proxy, so the origin
// only ever sees the upstream's exit IP (except for DirectSuffixes hosts).
type upstreamDialer struct {
	upstream       *url.URL // nil means always dial directly
	directSuffixes []string // normalized: lowercase, no leading/trailing dot
	direct         *net.Dialer

	// upstreamTLSConfig, when non-nil, overrides the TLS config used to talk
	// to an https:// upstream. Production leaves it nil (system roots);
	// tests inject a config trusting their fake proxy's certificate.
	upstreamTLSConfig *tls.Config
}

func newUpstreamDialer(cfg engineConfig) (*upstreamDialer, error) {
	upstream, err := parseUpstreamURL(cfg.UpstreamURL)
	if err != nil {
		return nil, err
	}
	d := &upstreamDialer{
		upstream: upstream,
		direct: &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	}
	for _, s := range cfg.DirectSuffixes {
		if n := normalizeSuffix(s); n != "" {
			d.directSuffixes = append(d.directSuffixes, n)
		}
	}
	return d, nil
}

func normalizeSuffix(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimLeft(s, ".")
	s = strings.TrimSuffix(s, ".")
	return s
}

// redacted describes the upstream for logs: scheme and host:port only, never
// credentials.
func (d *upstreamDialer) redacted() string {
	if d == nil || d.upstream == nil {
		return "direct"
	}
	return d.upstream.Scheme + "://" + net.JoinHostPort(d.upstream.Hostname(), d.upstream.Port())
}

func (d *upstreamDialer) shouldDirect(host string) bool {
	if d == nil || d.upstream == nil {
		return true
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	host = strings.Trim(host, "[]")
	for _, suffix := range d.directSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// dialContext dials addr (host:port), directly or via the upstream proxy.
// It matches the http.Transport DialContext signature.
func (d *upstreamDialer) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d == nil {
		d = &upstreamDialer{direct: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}}
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dial %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("dial %s: invalid port %q", host, portStr)
	}
	if d.shouldDirect(host) {
		return d.direct.DialContext(ctx, network, addr)
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("dial %s via %s: unsupported network %q", addr, d.redacted(), network)
	}

	proxyAddr := net.JoinHostPort(d.upstream.Hostname(), d.upstream.Port())
	conn, err := d.direct.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream %s: %w", d.redacted(), err)
	}

	// Bound the proxy handshake by the caller's context; if the context has
	// no deadline, cap it at 10s so a silent proxy cannot hang a dial.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(10 * time.Second)
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var tunneled net.Conn
	switch d.upstream.Scheme {
	case "socks5":
		err = d.socks5Handshake(conn, host, port)
		tunneled = conn
	case "http":
		tunneled, err = d.httpConnect(conn, addr)
	case "https":
		tunneled, err = d.httpsConnect(ctx, conn, addr)
	default:
		err = fmt.Errorf("unsupported upstream scheme %q", d.upstream.Scheme)
	}
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if ctx.Err() != nil {
		_ = tunneled.Close()
		return nil, ctx.Err()
	}
	_ = tunneled.SetDeadline(time.Time{})
	return tunneled, nil
}

// socks5Handshake performs a SOCKS5 CONNECT (RFC 1928) with optional
// username/password authentication (RFC 1929). Domain targets are sent with
// ATYP=domain so the proxy resolves them remotely; IP targets use the
// IPv4/IPv6 ATYP. The caller owns deadlines on conn.
func (d *upstreamDialer) socks5Handshake(conn net.Conn, host string, port int) error {
	var username, password string
	hasAuth := false
	if d.upstream.User != nil {
		hasAuth = true
		username = d.upstream.User.Username()
		password, _ = d.upstream.User.Password()
	}

	greeting := []byte{0x05, 0x01, 0x00}
	if hasAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 %s: send greeting: %w", d.redacted(), err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return fmt.Errorf("socks5 %s: read method selection: %w", d.redacted(), err)
	}
	if sel[0] != 0x05 {
		return fmt.Errorf("socks5 %s: unexpected version %d in method selection", d.redacted(), sel[0])
	}
	switch sel[1] {
	case 0x00: // no authentication
	case 0x02: // username/password
		if !hasAuth {
			return fmt.Errorf("socks5 %s: proxy requires username/password but none configured", d.redacted())
		}
		auth := make([]byte, 0, 3+len(username)+len(password))
		auth = append(auth, 0x01, byte(len(username)))
		auth = append(auth, username...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, password...)
		if _, err := conn.Write(auth); err != nil {
			return fmt.Errorf("socks5 %s: send credentials: %w", d.redacted(), err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("socks5 %s: read auth reply: %w", d.redacted(), err)
		}
		if authResp[0] != 0x01 || authResp[1] != 0x00 {
			return fmt.Errorf("socks5 %s: authentication failed (status %d)", d.redacted(), authResp[1])
		}
	case 0xff:
		return fmt.Errorf("socks5 %s: no acceptable authentication method", d.redacted())
	default:
		return fmt.Errorf("socks5 %s: proxy selected unsupported method %d", d.redacted(), sel[1])
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("socks5 %s: target hostname longer than 255 bytes", d.redacted())
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 %s: send connect request: %w", d.redacted(), err)
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fmt.Errorf("socks5 %s: read connect reply: %w", d.redacted(), err)
	}
	if head[0] != 0x05 {
		return fmt.Errorf("socks5 %s: unexpected version %d in connect reply", d.redacted(), head[0])
	}
	// BND.ADDR is variable-length; it must be consumed even on failure so the
	// reply is fully read, but on failure the connection is discarded anyway.
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var lenByte [1]byte
		if _, err := io.ReadFull(conn, lenByte[:]); err != nil {
			return fmt.Errorf("socks5 %s: read bound address length: %w", d.redacted(), err)
		}
		addrLen = int(lenByte[0])
	default:
		return fmt.Errorf("socks5 %s: unknown address type %d in connect reply", d.redacted(), head[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrLen)+2); err != nil { // BND.ADDR + BND.PORT
		return fmt.Errorf("socks5 %s: read bound address: %w", d.redacted(), err)
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5 %s: connect to %s:%d failed: %s (REP=%d)",
			d.redacted(), host, port, socks5ReplyText(head[1]), head[1])
	}
	return nil
}

func socks5ReplyText(rep byte) string {
	switch rep {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}

// httpConnect issues an HTTP CONNECT over an already-connected conn (plain
// TCP for http:// upstreams, TLS for https:// upstreams) and returns the
// tunneled connection. Bytes the proxy sent past the response headers that
// are already sitting in the read buffer are preserved via prefixConn.
func (d *upstreamDialer) httpConnect(conn net.Conn, addr string) (net.Conn, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\n", addr)
	fmt.Fprintf(&b, "Host: %s\r\n", addr)
	if d.upstream.User != nil {
		password, _ := d.upstream.User.Password()
		cred := d.upstream.User.Username() + ":" + password
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n",
			base64.StdEncoding.EncodeToString([]byte(cred)))
	}
	b.WriteString("Proxy-Connection: keep-alive\r\n\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, fmt.Errorf("connect via %s: send CONNECT: %w", d.redacted(), err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := readHeaderLine(br)
	if err != nil {
		return nil, fmt.Errorf("connect via %s: read response: %w", d.redacted(), err)
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return nil, fmt.Errorf("connect via %s: malformed response %q", d.redacted(), statusLine)
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil {
		return nil, fmt.Errorf("connect via %s: malformed status in %q", d.redacted(), statusLine)
	}
	// Consume response headers up to the blank line, with a size cap.
	total := len(statusLine)
	for {
		line, err := readHeaderLine(br)
		if err != nil {
			return nil, fmt.Errorf("connect via %s: read response headers: %w", d.redacted(), err)
		}
		total += len(line)
		if total > 64*1024 {
			return nil, fmt.Errorf("connect via %s: response headers too large", d.redacted())
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	if status != 200 {
		return nil, fmt.Errorf("connect via %s: proxy returned %s", d.redacted(), strings.TrimSpace(statusLine))
	}
	if n := br.Buffered(); n > 0 {
		prefix, err := br.Peek(n)
		if err != nil {
			return nil, fmt.Errorf("connect via %s: read buffered bytes: %w", d.redacted(), err)
		}
		return &prefixConn{Conn: conn, prefix: append([]byte(nil), prefix...)}, nil
	}
	return conn, nil
}

func readHeaderLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if len(line) > 64*1024 {
		return "", errors.New("header line too large")
	}
	return line, err
}

// httpsConnect wraps conn in TLS to the proxy itself, then issues CONNECT
// inside it. The proxy certificate is verified against the system roots.
// ServerName is set to the proxy host even when that host is an IP literal:
// crypto/x509 then verifies the certificate's IP SANs, which is exactly what
// tls.Dial does with the dial address. Leaving ServerName empty would skip
// name verification entirely, so it is never left empty here.
func (d *upstreamDialer) httpsConnect(ctx context.Context, conn net.Conn, addr string) (net.Conn, error) {
	var cfg *tls.Config
	if d.upstreamTLSConfig != nil {
		cfg = d.upstreamTLSConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = d.upstream.Hostname()
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if len(cfg.NextProtos) == 0 {
		cfg.NextProtos = []string{"http/1.1"}
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("connect via %s: TLS to proxy: %w", d.redacted(), err)
	}
	return d.httpConnect(tlsConn, addr)
}
