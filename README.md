# go-s5

[![CI](https://github.com/AeonDave/go-s5/actions/workflows/go.yml/badge.svg)](https://github.com/AeonDave/go-s5/actions/workflows/go.yml)

SOCKS5 client and server for Go. Open TCP tunnels with **CONNECT**, accept
inbound connections with **BIND**, or relay datagrams with **UDP ASSOCIATE**.
Use the packages in your application or run the included `s5` CLI.

[Quick start](#quick-start) · [CLI](#cli) · [Benchmarks](BENCHMARKS.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [MIT license](LICENSE)

## Install

Requires **Go 1.25 or later**. From your Go module:

```sh
go get github.com/AeonDave/go-s5@latest
```

## Quick start

### Start a local proxy

```go
package main

import (
	"log"
	"time"

	"github.com/AeonDave/go-s5/server"
)

func main() {
	srv := server.New(
		server.WithHandshakeTimeout(5*time.Second),
		server.WithMaxConnections(256),
		server.WithUDPAssociateLimits(64, 2*time.Minute),
	)
	log.Fatal(srv.ListenAndServe("tcp", "127.0.0.1:1080"))
}
```

> [!IMPORTANT]
> The server defaults to **no authentication** and **allow-all rules**.
> Keep it on loopback until you configure authentication and access rules.
> Use TLS to protect username/password credentials in transit.

### Dial through a proxy

`client.Dialer` has the `DialContext` shape of `net.Dialer`, so it drops into
`http.Transport`, gRPC, database drivers and anything else that takes a dial
function. Host names are resolved by the proxy.

```go
package main

import (
	"log"
	"net/http"

	"github.com/AeonDave/go-s5/client"
)

func main() {
	dialer, err := client.NewDialer("socks5://user:password@127.0.0.1:1080")
	if err != nil {
		log.Fatal(err)
	}
	httpClient := &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}}
	resp, err := httpClient.Get("https://example.org/")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	log.Print(resp.Status)
}
```

Pass several URLs to `NewDialer` for a multi-hop chain, and set
`TLSConfig` on a `Dialer.Chain` entry to reach that proxy over TLS.
`DialContext(ctx, "udp", addr)` and `ListenPacket` relay datagrams through a
UDP association that closes together with its control connection. UDP works
through a single proxy only: SOCKS5 carries datagrams outside the TCP chain.

Each proxy normally costs two round trips before data flows, three with
credentials. `client.WithPipelining` sends everything in one:

```go
dialer.Client = client.New(client.WithPipelining(2 * time.Second))
```

A proxy that loses the early messages (microsocks does) is detected on the
first dial and handled with the plain handshake from then on, at the cost of
that one wait.

For BIND, or to drive each protocol step yourself, use `DialChain` with an
empty target and call `BindStart` / `BindWait` or `UDPAssociate` on the
negotiated connection.

## CLI

From the repository root, run the server and client in separate terminals:

```sh
go run ./cmd/s5 server -listen 127.0.0.1:1080 -handshake-timeout 5s
```

```sh
go run ./cmd/s5 dial -socks 127.0.0.1:1080 -dest example.org:443
```

The second command checks connectivity and exits. Add `-stdio` to relay
stdin/stdout. Run `go run ./cmd/s5 help` for all flags.

## Configure and extend

| Task | Entry points |
|:---|:---|
| Authenticate clients | [Authenticators](auth/), `WithCredential`, `ListenAndServeTLS` |
| Control access and DNS | [Rules](rules/), [resolvers](resolver/), [middleware and rewriting](handler/) |
| Tune resource limits | [Server options](server/option.go), including connection rate, `WithTCPIdleTimeout`, BIND timeout and UDP idle cleanup |
| Run behind NAT or a firewall | `WithAdvertiseIP`, `WithBindPorts`, `WithBindIP` |
| Serve peer-to-peer UDP | `WithUDPFullCone`: one public endpoint per association, reachable by any remote host |
| Add protocol extensions | `WithCommandHandle` on the server, `Client.Request` on the client |
| Monitor traffic | [Counters and metrics hooks](server/metrics.go) with per-request byte counts for per-user accounting, [link quality](linkquality/) |
| Work with streams and packets | [TCP](client/tcp/), [UDP](client/udp/), [wire protocol](protocol/) |

Use `Shutdown(ctx)` to stop accepting connections and drain active requests.
If the deadline expires, call `Close()` to cancel the remaining work.

## Benchmarks

Measured against things-go, armon, txthinking and wzshiming with one shared
client: TCP throughput is a tie within the measurement spread, go-s5 is about
10% slower at tunnel setup on Linux, and ahead on UDP under load and on
memory per tunnel. With `WithPipelining`, opening a tunnel through a proxy
20 ms away drops from 124 ms to 42 ms.

[Results, limits and reproduction →](BENCHMARKS.md)

## Upgrading

v1.1.0 changes parts of the API. [CHANGELOG.md](CHANGELOG.md) lists every
change and what to do about it.
