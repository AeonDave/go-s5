# SOCKS5 server comparison harness

A nested Go module (`github.com/AeonDave/go-s5/bench/compare`) that runs the
same workloads, through the same hand-written client, against several Go SOCKS5
servers. The competitor dependencies live only in this module's `go.mod`; the
root module is untouched (`replace github.com/AeonDave/go-s5 => ../..`).

## Servers under test

Each is started in-process on a `127.0.0.1:0` listener with default settings
and no authentication. `direct` is the no-proxy ceiling (client talks straight
to the backend).

| Name         | Module                              | Pinned version (go.mod)                       |
|--------------|-------------------------------------|-----------------------------------------------|
| `go-s5`      | `github.com/AeonDave/go-s5/server`  | local checkout (`replace` => `../..`)         |
| `things-go`  | `github.com/things-go/go-socks5`    | `v0.1.4`                                      |
| `armon`      | `github.com/armon/go-socks5`        | `v0.0.0-20160902184237-e75332964ef5`          |
| `txthinking` | `github.com/txthinking/socks5`      | `v0.0.0-20260601051520-339b044ab0eb`          |
| `wzshiming`  | `github.com/wzshiming/socks5`       | `v0.10.0`                                     |

Indirect: `github.com/patrickmn/go-cache v2.1.0+incompatible`,
`github.com/txthinking/runnergroup v0.0.0-20210608031112-152c7c4432bf`.

Special handling (no library source is patched or vendored):

- **armon**: its default logger writes to stdout; the harness gives it a logger
  on `io.Discard` (things-go already defaults to that). It has no UDP
  ASSOCIATE (replies REP=0x07), so its UDP workloads are skipped.
- **txthinking**: `Server.ListenAndServe` binds TCP and UDP itself and exposes
  neither socket, so an ephemeral port is unknowable and the advertised UDP
  relay address would be port 0 (its shutdown also sleeps 300 ms per runner).
  The harness owns both sockets and runs the same two accept loops as
  `ListenAndServe` around the library's `NewClassicServer`, `Negotiate`,
  `GetRequest` and `DefaultHandle` (`TCPHandle`/`UDPHandle`). `ServerAddr` and
  `UDPConn` point at the harness sockets; TCP/UDP timeouts are 0 (the library
  documents no default); handler errors are not logged. Because the library
  never ends a UDP flow when `UDPTimeout == 0`, teardown closes the flows left
  in `UDPExchanges`.

## Client

`client_test.go` speaks raw bytes only: NoAuth greeting `05 01 00`, CONNECT to an
IPv4 target, UDP ASSOCIATE with `DST = 0.0.0.0:0`. Replies are parsed properly
(BND.ADDR length depends on ATYP) with exact reads, so nothing past the reply is
consumed. No library client is used. Every blocking operation has a deadline
(10 s for TCP, 2 s per UDP reply), so a stalled or silently dropping server
fails the benchmark instead of hanging it.

## Workloads

Each is a Go benchmark with one sub-benchmark per server plus `direct`.

| Benchmark           | One op is                                                                                                  | Reports |
|---------------------|------------------------------------------------------------------------------------------------------------|---------|
| `ConnectTunnel`     | a whole tunnel: dial proxy, greeting+CONNECT+4-byte payload in one write, read method reply + CONNECT reply + 4-byte echo, close | ns/op, B/op, allocs/op (client + proxy + backend) |
| `TCPUpload`         | one 64 KiB write into one established tunnel, backend discards                                             | MB/s    |
| `TCPDownload`       | `io.ReadFull` of exactly 64 KiB from one tunnel whose backend writes 64 KiB chunks forever                 | MB/s    |
| `TCPUploadParallel` | as `TCPUpload`, one tunnel per `RunParallel` worker (`GOMAXPROCS` tunnels, opened before the timer)        | MB/s (aggregate) |
| `UDPRoundTrip`      | one 256-byte datagram to a UDP echo backend and back through the association, one in flight, from one UDP socket bound to 127.0.0.1 | ns/op   |
| `UDPStream`         | one echo received while 32 datagrams of 256 bytes stay in flight through the association                   | ns/op, MB/s |
| `UDPFlood`          | one 256-byte datagram sent, without waiting, to a counting sink                                            | `delivered/s`, `lost-%` |
| `IdleTunnels`       | 1000 established idle CONNECT tunnels opened once (each proven live with a 1-byte echo); b.N is ignored    | `heap-B/tunnel`, `stack-B/tunnel`, `goroutines/tunnel`, ns/op = time to open+ping one tunnel |

`UDPFlood` is an overload test. The sender needs one system call per datagram
and a relay two, so the relay falls behind and the excess is dropped at its
socket. `delivered/s` is what reached the sink per second of sending.

`IdleTunnels` takes `HeapAlloc` and `StackInuse` (after two `runtime.GC()`)
and `runtime.NumGoroutine()` before and after opening the tunnels and divides
the difference by 1000. Goroutine stacks are not part of the heap figure. The harness's own cost (client sockets, one backend
goroutine and socket per tunnel, the connection slice) is identical for every
server, so differences between rows are attributable to the proxy; the `direct`
row shows that common part. The body runs on the first call only; the testing
package may call it again with a larger b.N, and those calls just republish the
numbers. `-benchtime=1x` avoids that.

## Limits

- Loopback only, client, proxy and backends in **one process** sharing the same
  CPUs and the same Go runtime/GC. Per-op numbers include the harness's client
  and backend work and GC pressure from every party; `B/op` and `allocs/op` are
  process-wide, not proxy-only. The `direct` row bounds that overhead.
- Loopback hides network latency, loss and real NIC behaviour; Windows and
  Linux loopback differ a lot (TCP stack, `splice` on Linux), so compare
  numbers only within one OS and one run.
- `TCPUpload` counts bytes accepted by the client socket, not bytes confirmed
  delivered (that is why `TCPDownload` exists); in-flight kernel and proxy
  buffers are not drained at the end.
- `ConnectTunnel` closes from the client side first, so TIME_WAIT sockets
  accumulate; long `-benchtime` on Windows can exhaust ephemeral ports.
- `UDPRoundTrip` measures latency with a single flow, not relay throughput;
  `UDPStream` and `UDPFlood` cover throughput, still with a single flow.
- Servers are used with defaults; tuning options (buffer sizes, rate limits,
  goroutine pools) are deliberately not applied.
- Go benchmarks call each sub-benchmark function several times with growing
  b.N; server, backends and connections are created and torn down on every call
  (outside the timed region) so sub-benchmarks never leak into each other.
  `go test -run Smoke` checks the client end to end and that stopping a server
  releases all of its goroutines.

## Run

From this directory, on each system:

```
bash run.sh
```

It writes the raw `go test` output to `results/<goos>.txt`: six samples of
every workload (three of `IdleTunnels`). `ConnectTunnel` runs a fixed number
of tunnels, `TUNNELS` (default 1000), because each one leaves sockets in
TIME_WAIT and a time-based run can exhaust the ephemeral ports.

Quick check that everything runs:

```
go test -run Smoke -count=1 .
go test -run '^$' -bench . -benchtime=200ms -count=1 -timeout=300s .
```

One workload or one server: `-bench 'ConnectTunnel/(direct|go-s5)$'`.
Summarise a results file with
[benchstat](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat).
