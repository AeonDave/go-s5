package compare

import (
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
)

// tcpBackend is a TCP server running handle once per accepted connection.
// Close stops the listener, closes every live connection and waits for all
// handler goroutines.
type tcpBackend struct {
	ln     net.Listener
	addr   netip.AddrPort
	handle func(net.Conn)

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

// startBackend starts a backend and registers its teardown with tb.Cleanup.
func startBackend(tb testing.TB, handle func(net.Conn)) *tcpBackend {
	tb.Helper()
	ln := listenLoopback(tb)
	bk := &tcpBackend{
		ln:     ln,
		addr:   ln.Addr().(*net.TCPAddr).AddrPort(),
		handle: handle,
		conns:  make(map[net.Conn]struct{}),
	}
	bk.wg.Add(1)
	go bk.acceptLoop()
	tb.Cleanup(bk.Close)
	return bk
}

func (bk *tcpBackend) acceptLoop() {
	defer bk.wg.Done()
	for {
		c, err := bk.ln.Accept()
		if err != nil {
			return
		}
		bk.mu.Lock()
		if bk.closed {
			bk.mu.Unlock()
			_ = c.Close()
			return
		}
		bk.conns[c] = struct{}{}
		bk.wg.Add(1)
		bk.mu.Unlock()
		go func() {
			defer bk.wg.Done()
			defer func() {
				_ = c.Close()
				bk.mu.Lock()
				delete(bk.conns, c)
				bk.mu.Unlock()
			}()
			bk.handle(c)
		}()
	}
}

func (bk *tcpBackend) Close() {
	_ = bk.ln.Close()
	bk.mu.Lock()
	bk.closed = true
	for c := range bk.conns {
		_ = c.Close()
	}
	bk.mu.Unlock()
	bk.wg.Wait()
}

// echoHandler echoes everything back.
func echoHandler(c net.Conn) {
	var buf [256]byte
	for {
		n, err := c.Read(buf[:])
		if err != nil {
			return
		}
		if _, err := c.Write(buf[:n]); err != nil {
			return
		}
	}
}

// discardHandler consumes and drops everything.
func discardHandler(c net.Conn) { _, _ = io.Copy(io.Discard, c) }

// chunk is the 64 KiB unit used by the upload and download workloads.
var chunk = func() []byte {
	b := make([]byte, 64<<10)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}()

// sourceHandler writes 64 KiB chunks until the connection fails or closes.
func sourceHandler(c net.Conn) {
	for {
		if _, err := c.Write(chunk); err != nil {
			return
		}
	}
}

// udpEcho is a UDP echo backend.
type udpEcho struct {
	conn *net.UDPConn
	addr netip.AddrPort
	done chan struct{}
}

// startUDPEcho starts the echo and registers its teardown with tb.Cleanup.
func startUDPEcho(tb testing.TB) *udpEcho {
	tb.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		tb.Fatal(err)
	}
	e := &udpEcho{conn: conn, addr: conn.LocalAddr().(*net.UDPAddr).AddrPort(), done: make(chan struct{})}
	go func() {
		defer close(e.done)
		buf := make([]byte, 2048)
		for {
			n, peer, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(buf[:n], peer)
		}
	}()
	tb.Cleanup(func() { _ = conn.Close(); <-e.done })
	return e
}
