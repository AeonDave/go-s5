package socks5_test

// Reproducible benchmarks for the README performance tables:
//
//	go test -bench . -benchmem -run xxx ./test/
//
// TCP relay throughput is reported as MB/s (b.SetBytes); the UDP benchmark
// reports one full proxied round trip per op, and the tunnel benchmark one
// complete CONNECT lifecycle.

import (
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/auth"
	client "github.com/AeonDave/go-s5/client"
	"github.com/AeonDave/go-s5/protocol"
	server "github.com/AeonDave/go-s5/server"
)

func benchServer(b *testing.B) (addr string, stop func()) {
	b.Helper()
	srv := server.New()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() { _ = srv.Close(); <-done }
}

func benchConnect(b *testing.B, socksAddr, destAddr string) net.Conn {
	b.Helper()
	conn, err := net.Dial("tcp", socksAddr)
	if err != nil {
		b.Fatal(err)
	}
	cli := client.New()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err = cli.Handshake(ctx, conn, nil); err != nil {
		b.Fatal(err)
	}
	dst, err := protocol.ParseAddrSpec(destAddr)
	if err != nil {
		b.Fatal(err)
	}
	if _, err = cli.Connect(ctx, conn, dst); err != nil {
		b.Fatal(err)
	}
	return conn
}

// BenchmarkConnectTunnel measures a whole short-lived tunnel: dial the proxy,
// negotiate, CONNECT, exchange a 4-byte echo and close. B/op and allocs/op
// cover the client, the proxy and the echo backend.
func BenchmarkConnectTunnel(b *testing.B) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var buf [64]byte
				for {
					n, err := c.Read(buf[:])
					if err != nil {
						return
					}
					if _, err = c.Write(buf[:n]); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	socksAddr, stop := benchServer(b)
	defer stop()

	port := backend.Addr().(*net.TCPAddr).Port
	// NoAuth greeting, CONNECT 127.0.0.1:port and the payload in one write.
	request := []byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port), 'p', 'i', 'n', 'g'}
	response := make([]byte, 2+10+4)
	b.ReportAllocs()
	for b.Loop() {
		conn, err := net.Dial("tcp", socksAddr)
		if err != nil {
			b.Fatal(err)
		}
		if _, err = conn.Write(request); err != nil {
			b.Fatal(err)
		}
		if _, err = io.ReadFull(conn, response); err != nil {
			b.Fatal(err)
		}
		_ = conn.Close()
	}
}

// BenchmarkTCPRelay measures CONNECT tunnel throughput: 64 KiB writes against
// a discarding backend. The MB/s figure is the single-stream relay rate.
func BenchmarkTCPRelay(b *testing.B) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _, _ = io.Copy(io.Discard, c); _ = c.Close() }(c)
		}
	}()

	socksAddr, stop := benchServer(b)
	defer stop()
	conn := benchConnect(b, socksAddr, backend.Addr().String())
	defer func() { _ = conn.Close() }()

	chunk := make([]byte, 64<<10)
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := conn.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkTCPRelayParallel measures aggregate relay throughput with one
// tunnel per CPU writing concurrently — how the server scales under
// many simultaneous streams.
func BenchmarkTCPRelayParallel(b *testing.B) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _, _ = io.Copy(io.Discard, c); _ = c.Close() }(c)
		}
	}()

	socksAddr, stop := benchServer(b)
	defer stop()

	workers := runtime.GOMAXPROCS(0)
	conns := make(chan net.Conn, workers)
	for range workers {
		conns <- benchConnect(b, socksAddr, backend.Addr().String())
	}
	defer func() {
		close(conns)
		for c := range conns {
			_ = c.Close()
		}
	}()

	chunk := make([]byte, 64<<10)
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		conn := <-conns
		defer func() { conns <- conn }()
		for pb.Next() {
			if _, err := conn.Write(chunk); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

// BenchmarkUDPRelayRoundTrip measures a full proxied UDP round trip: client ->
// relay -> echo backend -> relay -> client, with a 256-byte payload.
func BenchmarkUDPRelayRoundTrip(b *testing.B) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, peer, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], peer)
		}
	}()

	socksAddr, stop := benchServer(b)
	defer stop()

	ctrl, err := net.Dial("tcp", socksAddr)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = ctrl.Close() }()
	cli := client.New()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err = cli.Handshake(ctx, ctrl, nil); err != nil {
		b.Fatal(err)
	}
	assoc, _, err := cli.UDPAssociate(ctx, ctrl)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = assoc.Close() }()

	dest, err := protocol.ParseAddrSpec(echo.LocalAddr().String())
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 256)
	buf := make([]byte, 2048)

	b.ReportAllocs()
	for b.Loop() {
		if _, err := assoc.WriteTo(dest, payload); err != nil {
			b.Fatal(err)
		}
		if _, _, _, err := assoc.ReadFrom(buf); err != nil {
			b.Fatal(err)
		}
	}
}

// delayLink forwards TCP to upstream, delivering every chunk oneWay after it
// was read: a stand-in for the distance between a client and its proxy.
func delayLink(tb testing.TB, upstream string, oneWay time.Duration) string {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = ln.Close() })
	type chunk struct {
		due  time.Time
		data []byte
	}
	forward := func(dst, src net.Conn) {
		queue := make(chan chunk, 64)
		go func() {
			defer close(queue)
			for {
				buf := make([]byte, 4096)
				n, err := src.Read(buf)
				if n > 0 {
					queue <- chunk{time.Now().Add(oneWay), buf[:n]}
				}
				if err != nil {
					return
				}
			}
		}()
		for c := range queue {
			time.Sleep(time.Until(c.due))
			if _, err := dst.Write(c.data); err != nil {
				break
			}
		}
		_ = dst.Close()
		_ = src.Close()
		for range queue { // release the reader
		}
	}
	go func() {
		for {
			near, err := ln.Accept()
			if err != nil {
				return
			}
			far, err := net.Dial("tcp", upstream)
			if err != nil {
				_ = near.Close()
				continue
			}
			go forward(far, near)
			go forward(near, far)
		}
	}()
	return ln.Addr().String()
}

// BenchmarkDialLatency measures what a tunnel costs to open when the proxy is
// 20 ms away (40 ms per round trip), with the plain handshake and with
// WithPipelining. The target is next to the proxy.
func BenchmarkDialLatency(b *testing.B) {
	const oneWay = 20 * time.Millisecond
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	srv := server.New(server.WithCredential(auth.StaticCredentials{"user": "password"}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close(); <-served }()

	chain := []client.Hop{{
		Address: delayLink(b, ln.Addr().String(), oneWay),
		Creds:   &client.Credentials{Username: "user", Password: "password"},
	}}
	for _, mode := range []struct {
		name string
		cli  *client.Client
	}{
		{"plain", client.New()},
		{"pipelined", client.New(client.WithPipelining(time.Second))},
	} {
		b.Run(mode.name, func(b *testing.B) {
			for b.Loop() {
				conn, err := mode.cli.DialChain(context.Background(), chain, backend.Addr().String(), 0)
				if err != nil {
					b.Fatal(err)
				}
				_ = conn.Close()
			}
		})
	}
}
