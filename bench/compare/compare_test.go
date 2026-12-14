package compare

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// session is the proxy (or nothing, for the direct baseline) of one
// sub-benchmark call.
type session struct {
	direct bool
	addr   string // proxy address; unused for direct
}

// startSession starts the target's proxy and registers its teardown with
// b.Cleanup. Cleanups run last-in first-out, so a caller that creates the
// backend first, the session second and its connections last tears down
// connections, proxy, backend in that order.
func startSession(b testing.TB, t target) *session {
	b.Helper()
	if t.start == nil {
		return &session{direct: true}
	}
	addr, stop := t.start(b)
	b.Cleanup(stop)
	return &session{addr: addr}
}

// dial opens one tunnel to dst and sends payload with it: through the proxy
// (greeting + CONNECT + payload in one write) or, for the direct baseline,
// straight to the backend. On return the reply has been consumed.
func (s *session) dial(h *handshaker, dst netip.AddrPort, payload []byte) (net.Conn, error) {
	if s.direct {
		conn, err := net.Dial("tcp", dst.String())
		if err != nil {
			return nil, err
		}
		if err := conn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if len(payload) > 0 {
			if _, err := conn.Write(payload); err != nil {
				_ = conn.Close()
				return nil, err
			}
		}
		return conn, nil
	}
	conn, err := net.Dial("tcp", s.addr)
	if err != nil {
		return nil, err
	}
	if err := h.connect(conn, dst, payload); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// tunnel opens an established tunnel registered for closing with b.Cleanup.
func (s *session) tunnel(b testing.TB, h *handshaker, dst netip.AddrPort) net.Conn {
	b.Helper()
	conn, err := s.dial(h, dst, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = conn.Close() })
	return conn
}

func forEachTarget(b *testing.B, fn func(b *testing.B, t target)) {
	for _, t := range targets() {
		b.Run(t.name, func(b *testing.B) { fn(b, t) })
	}
}

// BenchmarkConnectTunnel measures a whole short-lived tunnel per op: dial the
// proxy, greeting+CONNECT+4-byte payload in one write, read method reply +
// CONNECT reply + 4-byte echo, close. B/op and allocs/op cover client, proxy
// and echo backend.
func BenchmarkConnectTunnel(b *testing.B) {
	forEachTarget(b, func(b *testing.B, t target) {
		bk := startBackend(b, echoHandler)
		s := startSession(b, t)
		var h handshaker
		payload := []byte("ping")
		var echo [4]byte
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			conn, err := s.dial(&h, bk.addr, payload)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := io.ReadFull(conn, echo[:]); err != nil {
				_ = conn.Close()
				b.Fatal(err)
			}
			_ = conn.Close()
			if !bytes.Equal(echo[:], payload) {
				b.Fatalf("echo = %q, want %q", echo[:], payload)
			}
		}
	})
}

// BenchmarkTCPUpload measures client->backend throughput through one tunnel:
// 64 KiB writes, backend discards. Bytes counted are those accepted by the
// client socket, not bytes confirmed delivered.
func BenchmarkTCPUpload(b *testing.B) {
	forEachTarget(b, func(b *testing.B, t target) {
		bk := startBackend(b, discardHandler)
		s := startSession(b, t)
		var h handshaker
		conn := s.tunnel(b, &h, bk.addr)
		dl := slidingDeadline{conn: conn}
		b.SetBytes(int64(len(chunk)))
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if err := dl.touch(); err != nil {
				b.Fatal(err)
			}
			if _, err := conn.Write(chunk); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkTCPDownload measures backend->client throughput through one tunnel:
// the backend writes 64 KiB chunks forever, the client reads exactly 64 KiB
// per op. Unlike upload this counts bytes delivered to the client.
func BenchmarkTCPDownload(b *testing.B) {
	forEachTarget(b, func(b *testing.B, t target) {
		bk := startBackend(b, sourceHandler)
		s := startSession(b, t)
		var h handshaker
		conn := s.tunnel(b, &h, bk.addr)
		dl := slidingDeadline{conn: conn}
		buf := make([]byte, len(chunk))
		b.SetBytes(int64(len(buf)))
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if err := dl.touch(); err != nil {
				b.Fatal(err)
			}
			if _, err := io.ReadFull(conn, buf); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkTCPUploadParallel is TCPUpload with one tunnel per RunParallel
// worker (GOMAXPROCS workers, tunnels opened before the timer starts).
func BenchmarkTCPUploadParallel(b *testing.B) {
	forEachTarget(b, func(b *testing.B, t target) {
		bk := startBackend(b, discardHandler)
		s := startSession(b, t)
		workers := runtime.GOMAXPROCS(0)
		conns := make(chan net.Conn, workers)
		var h handshaker
		for range workers {
			conns <- s.tunnel(b, &h, bk.addr)
		}
		b.SetBytes(int64(len(chunk)))
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			conn := <-conns
			dl := slidingDeadline{conn: conn}
			for pb.Next() {
				if err := dl.touch(); err != nil {
					b.Error(err)
					return
				}
				if _, err := conn.Write(chunk); err != nil {
					b.Error(err)
					return
				}
			}
		})
	})
}

// BenchmarkUDPRoundTrip measures one 256-byte datagram to a UDP echo backend
// and back through a UDP association (or directly), one in flight. A server
// that refuses UDP ASSOCIATE is skipped; a reply that does not arrive within
// the read deadline fails the benchmark.
func BenchmarkUDPRoundTrip(b *testing.B) {
	forEachTarget(b, func(b *testing.B, t target) {
		echo := startUDPEcho(b)
		s := startSession(b, t)

		// Datagrams always leave from one UDP socket bound to 127.0.0.1.
		sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = sock.Close() })

		peer := echo.addr // where datagrams are sent
		var hdr []byte    // SOCKS5 UDP header, empty for direct
		if !s.direct {
			ctrl, err := net.Dial("tcp", s.addr)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = ctrl.Close() }) // ends the association
			var h handshaker
			relay, err := h.associate(ctrl)
			var re *replyError
			if errors.As(err, &re) {
				b.Skipf("server does not provide UDP ASSOCIATE: %v", err)
			}
			if err != nil {
				b.Fatal(err)
			}
			peer = relay
			hdr = appendUDPHeader(nil, echo.addr)
		}

		payload := make([]byte, 256)
		for i := range payload {
			payload[i] = byte(i * 7)
		}
		out := append(hdr[:len(hdr):len(hdr)], payload...)
		in := make([]byte, 2048)
		// The read deadline is re-armed on every op: a lost datagram fails the
		// benchmark within udpTimeout of the send instead of hanging it.
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if err := sock.SetDeadline(time.Now().Add(udpTimeout)); err != nil {
				b.Fatal(err)
			}
			if _, err := sock.WriteToUDPAddrPort(out, peer); err != nil {
				b.Fatal(err)
			}
			n, _, err := sock.ReadFromUDPAddrPort(in)
			if err != nil {
				b.Fatalf("no UDP reply: %v", err)
			}
			got := in[:n]
			if !s.direct {
				if got, err = udpPayload(got); err != nil {
					b.Fatal(err)
				}
			}
			if !bytes.Equal(got, payload) {
				b.Fatalf("UDP reply differs from payload (%d bytes, want %d)", len(got), len(payload))
			}
		}
	})
}

// udpWindow is the number of datagrams UDPStream keeps in flight.
const udpWindow = 32

// BenchmarkUDPStream measures sustained datagram throughput: udpWindow
// 256-byte datagrams stay in flight to a UDP echo backend, and one op is one
// echo received (and replaced by a new datagram). Unlike UDPRoundTrip the
// relay always has a queue to drain, which is where batched receive and send
// pay off. A lost datagram shrinks the window and fails the benchmark once the
// window is empty and the read deadline expires.
func BenchmarkUDPStream(b *testing.B) {
	forEachTarget(b, func(b *testing.B, t target) {
		echo := startUDPEcho(b)
		s := startSession(b, t)
		sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = sock.Close() })

		peer := echo.addr
		var hdr []byte
		if !s.direct {
			ctrl, err := net.Dial("tcp", s.addr)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = ctrl.Close() })
			var h handshaker
			relay, err := h.associate(ctrl)
			var re *replyError
			if errors.As(err, &re) {
				b.Skipf("server does not provide UDP ASSOCIATE: %v", err)
			}
			if err != nil {
				b.Fatal(err)
			}
			peer = relay
			hdr = appendUDPHeader(nil, echo.addr)
		}
		out := append(hdr[:len(hdr):len(hdr)], make([]byte, 256)...)
		in := make([]byte, 2048)
		dl := slidingDeadline{conn: sock}
		// One round trip first: a relay that learns the client from its first
		// datagram must not see the window as a burst from an unknown source.
		if _, err := sock.WriteToUDPAddrPort(out, peer); err != nil {
			b.Fatal(err)
		}
		if err := dl.touch(); err != nil {
			b.Fatal(err)
		}
		if _, _, err := sock.ReadFromUDPAddrPort(in); err != nil {
			b.Fatalf("no UDP reply: %v", err)
		}
		for range udpWindow {
			if _, err := sock.WriteToUDPAddrPort(out, peer); err != nil {
				b.Fatal(err)
			}
		}
		b.SetBytes(256)
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if err := dl.touch(); err != nil {
				b.Fatal(err)
			}
			n, _, err := sock.ReadFromUDPAddrPort(in)
			if err != nil {
				b.Fatalf("UDP stream stalled: %v", err)
			}
			if n != len(out) {
				b.Fatalf("UDP reply is %d bytes, want %d", n, len(out))
			}
			if _, err := sock.WriteToUDPAddrPort(out, peer); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkUDPFlood measures relay capacity in one direction: the client
// sends 256-byte datagrams as fast as it can to a counting sink and never
// waits. A sender needs one system call per datagram and a relay two, so the
// relay falls behind, its socket queue fills and the excess is dropped there.
// delivered/s is what reached the sink per second of sending; lost-% is the
// share that did not. One op is one datagram sent.
func BenchmarkUDPFlood(b *testing.B) {
	forEachTarget(b, func(b *testing.B, t target) {
		sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = sink.Close() })
		s := startSession(b, t)
		sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = sock.Close() })

		sinkAddr := sink.LocalAddr().(*net.UDPAddr).AddrPort()
		peer := sinkAddr
		var hdr []byte
		if !s.direct {
			ctrl, err := net.Dial("tcp", s.addr)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = ctrl.Close() })
			var h handshaker
			relay, err := h.associate(ctrl)
			var re *replyError
			if errors.As(err, &re) {
				b.Skipf("server does not provide UDP ASSOCIATE: %v", err)
			}
			if err != nil {
				b.Fatal(err)
			}
			peer = relay
			hdr = appendUDPHeader(nil, sinkAddr)
		}
		out := append(hdr[:len(hdr):len(hdr)], make([]byte, 256)...)

		// The sink counts until no datagram has arrived for floodQuiet.
		delivered := make(chan int, 1)
		go func() {
			buf := make([]byte, 2048)
			n := 0
			for {
				_ = sink.SetReadDeadline(time.Now().Add(floodQuiet))
				if _, _, err := sink.ReadFromUDPAddrPort(buf); err != nil {
					delivered <- n
					return
				}
				n++
			}
		}()

		b.ResetTimer()
		start := time.Now()
		for b.Loop() {
			if _, err := sock.WriteToUDPAddrPort(out, peer); err != nil {
				b.Fatal(err)
			}
		}
		sending := time.Since(start)
		b.StopTimer()
		got := <-delivered
		b.ReportMetric(float64(got)/sending.Seconds(), "delivered/s")
		b.ReportMetric(100*float64(b.N-got)/float64(b.N), "lost-%")
	})
}

// floodQuiet is how long the UDPFlood sink waits for a further datagram
// before it reports its count.
const floodQuiet = 300 * time.Millisecond

// udpTimeout bounds the wait for each UDP reply.
const udpTimeout = 2 * time.Second

// idleTunnels is the number of established idle tunnels IdleTunnels opens.
const idleTunnels = 1000

type idleResult struct {
	heapPerTunnel  float64
	stackPerTunnel float64
	gorPerTunnel   float64
	nsPerTunnel    float64
}

// settleGoroutines spins until runtime.NumGoroutine has stopped changing, so
// goroutines still winding down from an earlier sub-benchmark (or not yet
// started by the server just launched) do not skew the baseline. It
// yields to the scheduler instead of sleeping and is bounded by a deadline.
func settleGoroutines() {
	deadline := time.Now().Add(2 * time.Second)
	last, stable := -1, 0
	for time.Now().Before(deadline) {
		runtime.Gosched()
		if n := runtime.NumGoroutine(); n == last {
			stable++
			if stable >= 2000 {
				return
			}
		} else {
			last, stable = n, 0
		}
	}
}

// memInUse returns the live heap and the memory held by goroutine stacks
// after two collections (the second empties sync.Pool victim caches). Stacks
// are not part of the heap figure, and a relay design that parks an extra
// goroutine per tunnel pays for it there.
func memInUse() (heap, stack uint64) {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc, ms.StackInuse
}

// measureIdle opens idleTunnels established tunnels to an echo backend, proves
// each is live with a 1-byte round trip (so the proxy's relay goroutines are
// running), and reports the heap, stack and goroutine growth per tunnel.
//
// The harness's own cost (client sockets, backend goroutine and socket per
// tunnel, this slice) is the same for every server, so differences between
// rows are attributable to the proxy; the direct row shows that common part.
func measureIdle(b testing.TB, t target) idleResult {
	b.Helper()
	bk := startBackend(b, echoHandler)
	s := startSession(b, t)
	conns := make([]net.Conn, 0, idleTunnels)
	b.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	settleGoroutines()
	heap0, stack0 := memInUse()
	gor0 := runtime.NumGoroutine()

	var h handshaker
	ping := []byte{0x5a}
	var pong [1]byte
	start := time.Now()
	for range idleTunnels {
		conn, err := s.dial(&h, bk.addr, ping)
		if err != nil {
			b.Fatal(err)
		}
		conns = append(conns, conn)
		if _, err := io.ReadFull(conn, pong[:]); err != nil {
			b.Fatal(err)
		}
		if pong[0] != ping[0] {
			b.Fatalf("echo = %x, want %x", pong[0], ping[0])
		}
	}
	elapsed := time.Since(start)
	settleGoroutines()
	heap1, stack1 := memInUse()
	gor1 := runtime.NumGoroutine()
	return idleResult{
		heapPerTunnel:  (float64(heap1) - float64(heap0)) / idleTunnels,
		stackPerTunnel: (float64(stack1) - float64(stack0)) / idleTunnels,
		gorPerTunnel:   float64(gor1-gor0) / idleTunnels,
		nsPerTunnel:    float64(elapsed.Nanoseconds()) / idleTunnels,
	}
}

// BenchmarkIdleTunnels opens 1000 established idle CONNECT tunnels once and
// reports heap bytes, goroutine stack bytes and goroutines per tunnel. The body does not depend on
// b.N: it runs on the first call of each sub-benchmark and later calls (the
// testing package re-invokes with growing b.N) only republish the result.
// ns/op is overridden to mean "time to open one tunnel and ping it". Use
// -benchtime=1x to avoid the re-invocations.
func BenchmarkIdleTunnels(b *testing.B) {
	for _, t := range targets() {
		var res *idleResult
		b.Run(t.name, func(b *testing.B) {
			if res == nil {
				r := measureIdle(b, t)
				res = &r
			}
			b.ReportMetric(res.heapPerTunnel, "heap-B/tunnel")
			b.ReportMetric(res.stackPerTunnel, "stack-B/tunnel")
			b.ReportMetric(res.gorPerTunnel, "goroutines/tunnel")
			b.ReportMetric(res.nsPerTunnel, "ns/op")
		})
	}
}
