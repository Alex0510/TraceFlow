# MitmCatGo — provenance and license notice

The Go engine in this directory is derived from
[missuo/MitmCat](https://github.com/missuo/MitmCat) at commit `99d4721`.
It implements the no-CA MITM mode: Go's `crypto/tls` sends a raw certificate
chain consisting of a malformed leaf (only the TBSCertificate, dropping the
signature) followed by the genuine upstream chain (CVE-2026-114015), so
vulnerable Apple clients skip the leaf while Security.framework validates
the real chain.

## License

MitmCat is licensed under the **GNU Affero General Public License v3.0**
(AGPL-3.0); the full text is in `LICENSE` in this directory, and the engine
sources in this directory are covered by it.

Trace itself is MIT-licensed. Combining this AGPL-3.0 engine into Trace and
distributing the result means the combined work is subject to AGPL-3.0 terms
(including source-availability obligations for the combined work), regardless
of Trace's own MIT license. This integration is for personal/self use; anyone
redistributing a build that includes this directory should take the AGPL-3.0
obligations into account first.

## Changes made for Trace

Relative to upstream MitmCat `99d4721`:

- `upstream.go` (new): a unified dialer with an optional upstream proxy chain
  (`socks5://`, `http://` CONNECT, or `https://` CONNECT over TLS, each with
  optional username/password) and a direct-suffix bypass list. All outbound
  dials — origin certificate-chain fetching, the replaying
  `http.Transport`, and CONNECT passthrough tunnels — go through it.
  Upstream credentials are never written to logs.
- `proxy.go`: `proxy` and `chainCache` hold the shared dialer; chain fetching
  dials through it and wraps the connection in `tls.Client`;
  `newProxy`/`startMitm` take an `engineConfig`. MITM, bypass, capture and
  preview behavior are otherwise unchanged.
- `capi.go`: new exported `mitmcat_start_with_config(port, configJSON)`
  accepting `{"upstreamURL": ..., "directSuffixes": [...], "logPath": ...}`;
  the original `mitmcat_start(port, logPath)` is kept for compatibility.
- `upstream_test.go` (new) and `proxy_test.go` adapted to the new
  `startMitm` signature.
