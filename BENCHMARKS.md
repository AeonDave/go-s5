# go-s5 benchmarks

[← README](README.md) · [Harness and raw results](bench/compare/)

go-s5 against four other Go SOCKS5 servers, each in-process with default
settings, driven by one shared raw-byte client so that only the servers
differ. Measured on **2026-12-14** on one AMD Ryzen 7 5800X host with Go
1.27.1, loopback only. Median of six samples (three for idle tunnels);
`direct` is the same workload without a proxy.

Versions: things-go/go-socks5 v0.1.4, armon/go-socks5 `e753329`,
txthinking/socks5 `339b044`, wzshiming/socks5 v0.10.0.

## Linux (Ubuntu on WSL2)

| Workload | direct | go-s5 | things-go | armon | txthinking | wzshiming |
|:---|---:|---:|---:|---:|---:|---:|
| Tunnel setup, µs | 209 | 536 | 490 | 486 | 479 | 605 |
| Tunnel setup, heap bytes | 1,304 | 4,529 | 7,608 | 7,028 | 6,626 | 68,567 |
| Tunnel setup, allocations | 24 | 86 | 70 | 68 | 69 | 69 |
| TCP upload, MiB/s | 2,384 | 1,896 | 1,784 | 1,917 | 218 | 1,965 |
| TCP download, MiB/s | 3,144 | 4,078 | 4,239 | 4,153 | 209 | 3,637 |
| TCP upload × 16, GiB/s | 11.97 | 10.11 | 10.37 | 9.14 | 2.76 | 9.03 |
| UDP round trip, µs | 17.6 | 34.2 | 32.4 | n/a | 112.5 | 32.3 |
| UDP stream, µs per datagram | 6.30 | 7.18 | 7.61 | n/a | 27.9 | 13.9 |
| UDP flood, delivered per second | 208,280 | 158,890 | 136,900 | n/a | 43,550 | 137,150 |
| UDP flood, lost | 0% | 14% | 27% | n/a | 52% | 28% |
| UDP allocations per round trip | 0 | 5 | 13 | n/a | 18 | 20 |
| Idle tunnel, heap + stack bytes | 3,634 | 17,188 | 85,433 | 17,058 | 9,688 | 20,589 |
| Idle tunnel, goroutines | 1 | 3 | 4 | 4 | 3 | 4 |

## Windows

| Workload | direct | go-s5 | things-go | armon | txthinking | wzshiming |
|:---|---:|---:|---:|---:|---:|---:|
| Tunnel setup, µs | 575 | 1,322 | 1,195 | 1,322 | 1,460 | 1,694 |
| Tunnel setup, heap bytes | 1,844 | 6,390 | 76,908 | 73,776 | 7,794 | 135,272 |
| Tunnel setup, allocations | 28 | 100 | 85 | 82 | 80 | 83 |
| TCP upload, MiB/s | 517 | 250 | 268 | 275 | 90 | 266 |
| TCP download, MiB/s | 615 | 212 | 199 | 215 | 64 | 209 |
| TCP upload × 16, MiB/s | 2,783 | 1,365 | 1,392 | 1,384 | 742 | 1,355 |
| UDP round trip, µs | 33.8 | 60.1 | 69.2 | n/a | 120.8 | 61.4 |
| UDP stream, µs per datagram | 13.7 | 13.2 | 13.9 | n/a | 24.6 | 28.2 |
| UDP flood, delivered per second | 57,470 | 52,300 | 51,180 | n/a | 62,070 | 46,210 |
| UDP flood, lost | 0% | 36% | 41% | n/a | 12% | 40% |
| UDP allocations per round trip | 0 | 1 | 13 | n/a | 18 | 20 |
| Idle tunnel, heap + stack bytes | 9,943 | 90,958 | 160,363 | 89,793 | 21,060 | 91,371 |
| Idle tunnel, goroutines | 1 | 3 | 4 | 4 | 3 | 4 |

armon/go-socks5 has no UDP ASSOCIATE.

## Reading the numbers

- **TCP throughput is a tie** between go-s5, things-go, armon and wzshiming
  on both systems: the differences are inside the run-to-run spread (up to
  ±21% on Linux upload, ±69% on one Windows upload sample set). On Linux all
  four hand the relay to `splice(2)`; the kernel sets the pace.
- **Tunnel setup on Linux is where go-s5 is behind**, by about 10% against
  things-go, armon and txthinking. Roughly half of that gap is the price of
  dialing with a cancellable context, which lets `Close` and `Shutdown`
  interrupt a connect in progress: the same server dialing with an
  uncancellable context measured 515 µs against 545 µs. The rest is not
  attributed. On Windows the setup times overlap.
- **go-s5 allocates the least memory per tunnel** on both systems, and far
  less on Windows, where the others allocate two 32 KiB copy buffers per
  tunnel and go-s5 borrows them from a pool.
- **UDP under load** favours go-s5 on Linux: more datagrams delivered and
  about half the loss of things-go and wzshiming when flooded, though that
  sample set is noisy (±41%). Single round trips are within 6% of each other
  on Linux, go-s5 last; batching with `recvmmsg`/`sendmmsg` does not help
  when one datagram is in flight.
- **Idle tunnels** cost go-s5 the same as armon on both systems. On Windows
  every non-spliced tunnel holds two 32 KiB buffers while idle; txthinking,
  with smaller buffers, holds a quarter of the memory.

## Client handshake over a slow link

`BenchmarkDialLatency` opens a tunnel with credentials through a proxy placed
20 ms away (40 ms per round trip) by a delaying forwarder.

| Client | Windows | Linux | Round trips |
|:---|---:|---:|---:|
| Plain handshake | 124.9 ms | 123.2 ms | 3 |
| `WithPipelining` | 42.3 ms | 41.3 ms | 1 |

The forwarder delays data, not the TCP connection to the proxy, which adds
one more round trip to both rows on a real link. Without credentials the
plain handshake takes two round trips.

Pipelining was also tried against each server above and against microsocks
`add78bb`. The five Go servers completed it. microsocks, with and without
authentication, dropped the early messages: the first dial fell back to the
plain handshake after the probe window, later dials went plain directly.

## Limits

Client, proxy and backend share one process, its CPUs and its garbage
collector, over loopback. Heap and allocation figures cover all three
parties; the `direct` column bounds the common part. TCP upload counts
bytes the client socket accepted, not bytes delivered. UDP runs use a
single flow. These are not capacity estimates: there are no latency
percentiles, no runs with thousands of concurrent tunnels and no soak
tests.

## Reproduce

```sh
cd bench/compare && bash run.sh
```

The script writes the raw `go test` output to
[`bench/compare/results/<goos>.txt`](bench/compare/results/); see the
[harness README](bench/compare/README.md) for each workload and for how
every server is started. The library's own micro-benchmarks live in
[`server/handshake_test.go`](server/handshake_test.go) and
[`test/bench_test.go`](test/bench_test.go):

```sh
go test -run '^$' -bench . -benchmem ./server ./test
```
