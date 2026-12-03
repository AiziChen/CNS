# Patch notes (critical bugs + other bugs)

NOT COMPILED OR RUN when produced (no Go toolchain available). Before deploying:

    go build ./... && go vet ./...

## Critical
- http_tunnel.go: header read now appends (`payload[payloadLen:]`), is size-capped, and no longer panics on >8 KB input.
- http_tunnel.go / tlsSide.go: listen error is checked before `defer listener.Close()` / TFO (no nil-interface panic).
- cns.go: supervisor restarts with exponential backoff (1s..30s) instead of a tight loop.
- CuteBi_XorCrypt.go: empty Host no longer indexes `hostDec[-1]`.
- tcp.go / http_tunnel.go / udp.go: host parsing only sees the current header (no stale pooled bytes); each forwarding
  direction has its own buffer, returned to the pool only after both directions finish; UDP initial data is copied.

## Other bugs
- udp.go: `httpUDP_data[pkgSub+5]`; a failed single datagram write is skipped instead of ending the session; length guard in initUdp.
- tlsSide.go: SAN is the real hostname (was one letter per character); cert load failure is fatal; key-gen error checked.
- config/cns.json: example no longer uses cert_file/key_file (never parsed); use CertFile/KeyFile.
- cns.go: PID file holds the supervisor PID; supervisor signal handling is race-free; SIGTERM exits 0.
- tcp.go: half-close (CloseWrite) instead of tearing both sides down on first EOF; data returned together with an error is not dropped.
- tcp.go: host without port handled with net.SplitHostPort (bare IPv6 works).
- http_tunnel.go: waits for >=7 bytes before deciding HTTP vs httpUDP; header end found anywhere in the buffer; bytes after the header are replayed.
- sys_isNotWin.go: File() error handled in enableTcpFastopen.

## Not changed (needs your decision)
- Plain listeners also upgrade to TLS when a Tls section exists (startHttpTunnel passes config.Tls.tlsConfig).
- Security and performance items (ACLs, auth, XOR replacement, buffers, deadlines, DNS cache, lazy UDP buffers).

---

# Security group (second patch round)

Also NOT compiled or run. Run `go build ./... && go vet ./...` first.

## Added
- security.go (new): destination ACL, dialer with 10 s timeout, connection limiter, panic recovery, 404 camouflage, `vlog`.
- Destination ACL: TCP, DNS-over-UDP and UDP relay refuse loopback, RFC1918, 100.64/10, link-local (169.254.169.254), multicast and reserved ranges.
  The check runs in `net.Dialer.Control` on the resolved IP, so DNS rebinding is covered. Disable with `Allow_private_dest: true`.
- Limits: `Header_timeout` (10 s total for header, includes TLS handshake), `Max_conns` (50000), `Max_conns_per_ip` (2000; loopback exempt).
- Probing resistance: host is validated BEFORE any response; failures get a plain 404 page. Custom "CuteBi" banners removed from all responses.
  `Sec-WebSocket-Accept` is now computed per RFC 6455 when the client sends a key.
- Error replies no longer echo the destination or the dial error; destinations and client IPs are logged only with `Verbose: true`.
- httpDNS: max 128 concurrent lookups, 5 s lookup timeout, private IPs filtered from answers, generic error pages.
- TLS: `MinVersion: TLS 1.2`; auto-generated certs no longer say "Acme Co" (CN = host or "localhost").
- `recover()` around each connection, the TCP forward goroutine and both UDP goroutines.
- Startup warnings: empty or short `Encrypt_password`, running as root, `Allow_private_dest`.
- TFO no longer requires root. cns.service: hardened systemd unit (uses `CHILD_PORC=true` to skip the built-in supervisor).

## Behavior changes to be aware of
- Destinations in private ranges are blocked by default, including `127.0.0.1:53` for DNS-over-UDP.
- Wire format of the 101/200 responses changed slightly (no Server banner). Clients that match on the old banner text would break.
- On a dial failure the client now just sees the connection close.

## Deliberately NOT changed (protocol-level, needs client changes)
- The XOR "encryption" and the 1-byte "authentication" are unchanged. Real fix: TLS with a real certificate (clients must verify it)
  plus an HMAC token with timestamp, or an AEAD cipher. This breaks existing clients, so it is not done here.
- httpDNS remains unauthenticated (limits only).
- Plain listeners still upgrade to TLS when a Tls section exists (see previous notes).

---

# Performance group (third patch round)

Also NOT compiled or run (the XOR keystream algorithm was checked against the original with a Python model, 0 mismatches
over 300 random cases incl. chunk boundaries and key lengths > 256). Run `go build ./... && go vet ./...` and benchmark on your own traffic.

## Added
- Buffers: forwarding buffers are 32 KB (`Buffer_size`, 4 KB..1 MB) instead of 8 KB. Pools now hold `*[]byte` (no allocation on Put).
  The request header uses its own 8 KB pool, so pending/half-open connections do not pin 32 KB each.
- Deadlines: read/write deadlines are refreshed at most once per second per direction instead of 3 `SetDeadline` calls per chunk.
  Both ends' read deadlines are still refreshed (activity in either direction keeps the session alive).
- XOR: keystream precomputed and expanded (`initXorKey`), XORed 8 bytes at a time.
- DNS: dnscache.go (45 s TTL cache, 5 s negative cache, concurrent lookups for the same name coalesced) used by httpDNS.
  `dns_tcpOverUdp` now serves multiple queries per connection over one UDP socket (30 s idle timeout).
- UDP: buffers allocated on demand. Idle sessions hold no buffer; datagrams <= 2 KB use a small buffer, larger ones the 64 KB buffer.
  Linux uses `recvfrom(MSG_PEEK|MSG_TRUNC)` to learn the datagram size before taking a buffer; other OSes keep the old 64 KB behavior.
- Optional `Enable_splice` (default off): zero-copy `io.Copy` between raw TCP connections when there is no password and no TLS.

## Behavior changes / trade-offs
- Memory per TCP session is now 2 x `Buffer_size` (64 KB by default, was 16 KB). Lower `Buffer_size` if you hold very many idle sessions.
- `Enable_splice` has no idle timeout (keepalive only), so idle-but-alive connections are not reaped.
- DNS-over-TCP: the XOR offset for replies now continues across replies on one connection (the first reply is identical to before).
  A client that expects the offset to reset on every reply would only break on the 2nd+ reply of a connection (which the old server never served).
- httpDNS answers can be up to 45 s stale (Go's resolver does not expose record TTLs).
- Queries shorter than the 12-byte DNS header are rejected in dns_tcpOverUdp.
- Empty UDP datagrams from the server side are skipped instead of ending the session.

---

# Review fixes (fourth patch round)

Also NOT compiled or run. Run `go build ./... && go vet ./...` first.

## Fixed
- udp.go `writeToServer`: an incomplete trailing packet now returns `pkgSub` (was `0`), so packets already forwarded in the same read are no longer re-sent.
  Empty-payload packets (IPv4 `pkgLen <= 10`, IPv6 `<= 22`) are skipped instead of blocking the rest of the stream. A bad header ends the session (`-1`) because the stream cannot resync.
- udp.go `udpServerToClient`: IPv4 detection uses `To4()`; on hosts without IPv6 the source IP is 4 bytes and the old 0xffff prefix test framed IPv4 replies as IPv6.
- cns.go / http_tunnel.go / tlsSide.go: every listener reports whether it bound; the process exits (`log.Fatal`) if none did, so the supervisor/systemd can restart it. Partial failure (e.g. `[::1]` without IPv6) keeps running.
- cns.go: `Tcp_timeout`/`Udp_timeout`/`Header_timeout` <= 0, empty `Udp_flag` and empty `Proxy_key` fall back to defaults.
- dns.go: `dn=` (and `type=AAAA`, `ttl=1`) are only looked for in the request line, so a Cookie/User-Agent containing `dn=` no longer turns a tunnel request into httpDNS. When every answer is filtered or missing, a 404 is sent instead of silently closing.
- sys_isNotWin.go: `Setrlimit` errors are handled (falls back to raising the soft limit to the hard limit) and a warning is logged if the limit is below 1048576 or below `2 * Max_conns`.
- cns.go: new `Log_path`; with `-daemon=true` stdout/stderr go to that file (otherwise they went to /dev/null). Config is now read before the daemon fork. Removed dead `err` code in `handleCmd`.
- cns.go: help text uses `fmt.Print` (vet flags `Println` with a trailing `\n`).
- go.mod: added `go 1.18` and a trailing newline.
- TFO moved to tfo_linux.go (uses `SyscallConn().Control`, no `File().Fd()`, which switched the shared listener socket to blocking mode) and tfo_other.go (logs and ignores on non-Linux; option number 0x17 is Linux-only).
- tcp.go: DNS detection uses `SplitHostPort` + port `53`, so a bare IPv6 address like `2001:db8::53` is no longer treated as DNS.

## Not fixed (needs client changes)
- Requests containing `Udp_flag` still get the 101/200 reply before anything is verified, because with `Encrypt_password` the first authenticating bytes only arrive after that reply. Closing this needs a protocol change (e.g. client proves knowledge of the key in the HTTP header).
