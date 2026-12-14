package compare

// Starts each SOCKS5 server under test in-process on a 127.0.0.1:0 listener
// with default settings and no authentication.

import (
	"context"
	"io"
	"log"
	"net"
	"sync"
	"testing"

	s5server "github.com/AeonDave/go-s5/server"
	armon "github.com/armon/go-socks5"
	things "github.com/things-go/go-socks5"
	txt "github.com/txthinking/socks5"
	wz "github.com/wzshiming/socks5"
)

// target is one row of every benchmark: the direct baseline (start == nil) or
// a proxy.
type target struct {
	name string
	// start launches the proxy and returns its address and a stop function.
	start func(tb testing.TB) (addr string, stop func())
}

func targets() []target {
	return []target{
		{name: "direct"},
		{name: "go-s5", start: startGoS5},
		{name: "things-go", start: startThingsGo},
		{name: "armon", start: startArmon},
		{name: "txthinking", start: startTxthinking},
		{name: "wzshiming", start: startWzshiming},
	}
}

func listenLoopback(tb testing.TB) net.Listener {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	return ln
}

// serveOn runs serve on a fresh loopback listener. stop closes the listener
// and waits for the accept loop to return. Established connections are not
// tracked: the benchmarks close their client sockets first, which ends every
// per-connection handler of every server.
func serveOn(tb testing.TB, serve func(net.Listener) error) (addr string, stop func()) {
	tb.Helper()
	ln := listenLoopback(tb)
	done := make(chan struct{})
	go func() { defer close(done); _ = serve(ln) }()
	return ln.Addr().String(), func() { _ = ln.Close(); <-done }
}

// go-s5: server.New() with defaults, exactly as test/bench_test.go in the root
// module. Close cancels every connection without waiting for its goroutines;
// Shutdown then waits for them, so nothing of this server outlives stop.
func startGoS5(tb testing.TB) (string, func()) {
	tb.Helper()
	srv := s5server.New()
	ln := listenLoopback(tb)
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() {
		_ = srv.Close()
		<-done
		ctx, cancel := context.WithTimeout(context.Background(), ioTimeout)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			tb.Errorf("go-s5 connections did not drain: %v", err)
		}
	}
}

// things-go/go-socks5: NewServer() defaults (no-auth, permit-all, DNS
// resolver, logger writing to io.Discard).
func startThingsGo(tb testing.TB) (string, func()) {
	return serveOn(tb, things.NewServer().Serve)
}

// armon/go-socks5: New(&Config{}) defaults (no-auth, permit-all). The library
// default logger writes to os.Stdout; it is pointed at io.Discard so error
// lines cannot pollute benchmark output (things-go already defaults to
// io.Discard). It has no UDP ASSOCIATE (replies "command not supported").
func startArmon(tb testing.TB) (string, func()) {
	tb.Helper()
	srv, err := armon.New(&armon.Config{Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		tb.Fatal(err)
	}
	return serveOn(tb, srv.Serve)
}

// wzshiming/socks5: NewServer() defaults (no authentication, 10 s handshake
// timeout, no logger).
func startWzshiming(tb testing.TB) (string, func()) {
	return serveOn(tb, wz.NewServer().Serve)
}

// txthinking/socks5 needs special handling. Server.ListenAndServe resolves
// s.Addr itself and binds TCP and UDP on that address without exposing the
// listeners, so an ephemeral port cannot be learned, and ServerAddr (the UDP
// relay address advertised in the ASSOCIATE reply) would carry port 0. Its
// shutdown (runnergroup) also sleeps 300 ms per runner. The harness therefore
// owns the two sockets and runs the same accept loops as ListenAndServe
// (library code: NewClassicServer, Negotiate, GetRequest, DefaultHandle
// TCPHandle/UDPHandle), with ServerAddr and UDPConn set to the harness
// sockets. No library source is modified. Timeouts are 0 (disabled), the
// library has no documented default. Handler errors are not logged.
func startTxthinking(tb testing.TB) (string, func()) {
	tb.Helper()
	ln := listenLoopback(tb)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = ln.Close()
		tb.Fatal(err)
	}
	s, err := txt.NewClassicServer(ln.Addr().String(), "127.0.0.1", "", "", 0, 0)
	if err != nil {
		_ = ln.Close()
		_ = uc.Close()
		tb.Fatal(err)
	}
	s.ServerAddr = uc.LocalAddr()
	s.UDPConn = uc
	s.Handle = &txt.DefaultHandle{}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // TCP accept loop, as in Server.ListenAndServe
		defer wg.Done()
		tl := ln.(*net.TCPListener)
		for {
			c, err := tl.AcceptTCP()
			if err != nil {
				return
			}
			go func(c *net.TCPConn) {
				defer func() { _ = c.Close() }()
				if err := s.Negotiate(c); err != nil {
					return
				}
				r, err := s.GetRequest(c)
				if err != nil {
					return
				}
				_ = s.Handle.TCPHandle(s, c, r)
			}(c)
		}
	}()
	go func() { // UDP read loop, as in Server.ListenAndServe
		defer wg.Done()
		for {
			b := make([]byte, 65507)
			n, addr, err := uc.ReadFromUDP(b)
			if err != nil {
				return
			}
			go func(addr *net.UDPAddr, b []byte) {
				d, err := txt.NewDatagramFromBytes(b)
				if err != nil || d.Frag != 0x00 {
					return
				}
				_ = s.Handle.UDPHandle(s, addr, d)
			}(addr, b[:n])
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		_ = uc.Close()
		wg.Wait()
		// With UDPTimeout == 0 and no association limit the library never ends
		// its per-flow relay goroutines on its own; close their sockets.
		for _, it := range s.UDPExchanges.Items() {
			if ue, ok := it.Object.(*txt.UDPExchange); ok {
				_ = ue.RemoteConn.Close()
			}
		}
	}
}
