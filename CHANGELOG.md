# Changelog

## v1.1.0

This release changes parts of the API without a new major version: update
callers as listed under "Changed: action needed".

### Added

- `client.Dialer`, `client.NewDialer` and `client.ParseHop`: a `DialContext`
  for TCP and UDP built from `socks5://` URLs, usable wherever a dial
  function is accepted. `ListenPacket` returns a UDP association that closes
  with its control connection.
- `client.WithPipelining`: one round trip per proxy instead of two or three,
  with automatic fallback for proxies that cannot take it.
- `Client.Request` and `server.WithCommandHandle` /
  `server.WithCommandMiddleware` for extension commands.
- `server.WithUDPFullCone`: one public UDP endpoint per association,
  reachable by any remote host.
- `server.WithAdvertiseIP` and `server.WithBindPorts` for servers behind NAT
  or a firewall.
- `server.WithTCPIdleTimeout`.
- `server.BufferPool` as the public contract of `WithBufferPool`.
- `MarshalBinary()` on requests, replies and datagrams, reporting encoding
  errors.
- [Comparative benchmarks](BENCHMARKS.md) against four other Go SOCKS5
  servers.

### Changed: action needed

- Import `client/tcp` and `client/udp` directly for helper types and options.
  The root client package no longer re-exports them.
- Use `WithBindIP` for both BIND and UDP. `WithUseBindIpBaseResolveAsUdpAddr`
  is gone.
- `Metrics.RelayBytes` receives the request and separate sent and received
  counts: `RelayBytes(req, sent, received)`.
- `Bytes()` returns nil for requests, replies and datagrams with an invalid
  address or port. Use `MarshalBinary()` to get the error.
- `tcp.Stream.Relay` no longer ends a tunnel after five idle seconds. Opt in
  with `WithRelayActivityTimeout`.
- The default relay pools are separate: 32 KiB buffers for TCP and 64 KiB for
  UDP. `WithBufferPool` replaces both, and a pool with smaller buffers serves
  TCP only.

### Changed: behavior

- `UDPAssociate` advertises the all-zero address, as RFC 1928 requires of a
  client that cannot know its address as seen by the proxy, and `ReadFrom`
  skips fragments and datagrams that do not come from the relay.
- UDP writes report payload bytes only. Fragmented datagrams are dropped.
- Requests and datagrams with an empty domain name are refused. An IP literal
  sent as a domain name reaches rules as an IP.
- A CONNECT through a custom dialer whose local address is not an IP endpoint
  succeeds with an all-zero bound address instead of failing.
- A BIND or UDP relay socket bound to the wildcard address is reported to
  the client at the address it reached the proxy on.
- `rules.NewPermitAll` also allows extension commands registered with
  `WithCommandHandle`.
- The default outbound dialer gives up connecting after 30 seconds. UDP
  destinations idle for two minutes are released unless
  `WithUDPAssociateLimits` says otherwise.

### Fixed

- `Close()` reaches connections left running by a timed-out `Shutdown()`.
- The connection cap holds across several listeners.
- Saturated goroutine pools and closing tunnels can no longer deadlock.
- Relay cancellation, EOF propagation and half-close, including connections
  that cannot half-close and connections wrapped by link-quality tracking.
- BIND `Accept` returns when the server is cancelled.
- Data race between `Close` and `SetDeadline` on UDP associations.
- Loss or truncation of UDP datagrams larger than 32 KiB.
- Client SOCKS, TLS and DNS steps honor context cancellation.
- `s5 dial -send` could miss the response.
- Link-quality score for sub-millisecond latencies.

## v1.0.0 and earlier

See the [commit history](https://github.com/AeonDave/go-s5/commits/v1.0.0).
