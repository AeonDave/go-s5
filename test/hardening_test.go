package socks5_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/auth"
	client "github.com/AeonDave/go-s5/client"
	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/internal/protocol"
	"github.com/AeonDave/go-s5/linkquality"
	server "github.com/AeonDave/go-s5/server"

	"github.com/stretchr/testify/require"
)

// socksRequest negotiates NoAuth, sends request and returns the reply.
func socksRequest(t *testing.T, socksAddr string, request []byte) (net.Conn, protocol.Reply) {
	t.Helper()
	conn, err := net.Dial("tcp", socksAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = conn.Write(append([]byte{protocol.VersionSocks5, 1, protocol.MethodNoAuth}, request...))
	require.NoError(t, err)
	method := make([]byte, 2)
	_, err = io.ReadFull(conn, method)
	require.NoError(t, err)
	rep, err := protocol.ParseReply(conn)
	require.NoError(t, err)
	return conn, rep
}

// An empty host makes net.Dial target the local machine, which would let a
// client reach the proxy's own loopback services past IP-based rules.
func TestConnectRejectsEmptyDomain(t *testing.T) {
	loopback, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = loopback.Close() }()
	reached := make(chan struct{})
	go func() {
		if c, err := loopback.Accept(); err == nil {
			_ = c.Close()
			close(reached)
		}
	}()
	dialed := make(chan string, 1)
	socksAddr, stop := startSocks5(t, server.WithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed <- addr
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}))
	defer stop()

	port := loopback.Addr().(*net.TCPAddr).Port
	_, rep := socksRequest(t, socksAddr, []byte{
		protocol.VersionSocks5, protocol.CommandConnect, 0, protocol.ATYPDomain, 0, byte(port >> 8), byte(port),
	})
	require.Equal(t, protocol.RepHostUnreachable, rep.Response)
	select {
	case addr := <-dialed:
		t.Fatalf("server dialed %q for an empty domain", addr)
	case <-reached:
		t.Fatal("empty domain reached the proxy's loopback listener")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestUDPDropsEmptyDomainDatagram(t *testing.T) {
	dialed := make(chan string, 1)
	socksAddr, stop := startSocks5(t, server.WithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed <- addr
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}))
	defer stop()

	_, rep := socksRequest(t, socksAddr, []byte{
		protocol.VersionSocks5, protocol.CommandAssociate, 0, protocol.ATYPIPv4, 0, 0, 0, 0, 0, 0,
	})
	require.Equal(t, protocol.RepSuccess, rep.Response)
	relay := &net.UDPAddr{IP: rep.BndAddr.IP, Port: rep.BndAddr.Port}
	client, err := net.DialUDP("udp", nil, relay)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()

	// RSV, FRAG, ATYP=domain, LEN=0, PORT=53, payload.
	_, err = client.Write([]byte{0, 0, 0, protocol.ATYPDomain, 0, 0, 53, 'x'})
	require.NoError(t, err)
	select {
	case addr := <-dialed:
		t.Fatalf("server dialed %q for an empty domain datagram", addr)
	case <-time.After(150 * time.Millisecond):
	}
}

// pipeConn reports a local address that is not an IP endpoint, as
// tunnels, multiplexers and in-memory transports do.
type pipeConn struct{ net.Conn }

func (pipeConn) CloseWrite() error { return nil }

func TestConnectSucceedsWhenDialerHasNoIPLocalAddr(t *testing.T) {
	socksAddr, stop := startSocks5(t, server.WithDial(func(context.Context, string, string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() { _, _ = io.Copy(far, far) }()
		return pipeConn{near}, nil
	}))
	defer stop()

	conn, rep := socksRequest(t, socksAddr, []byte{
		protocol.VersionSocks5, protocol.CommandConnect, 0, protocol.ATYPIPv4, 192, 0, 2, 1, 0, 80,
	})
	require.Equal(t, protocol.RepSuccess, rep.Response)
	require.True(t, rep.BndAddr.IP.IsUnspecified())
	require.Zero(t, rep.BndAddr.Port)

	_, err := conn.Write([]byte("ping"))
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(conn, echo)
	require.NoError(t, err)
	require.Equal(t, "ping", string(echo))
}

type recordRule struct{ seen chan protocol.AddrSpec }

func (r recordRule) Allow(ctx context.Context, req *handler.Request) (context.Context, bool) {
	r.seen <- *req.DestAddr
	return ctx, false
}

type failResolver struct{ t *testing.T }

func (r failResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	r.t.Errorf("resolver called for IP literal %q", name)
	return ctx, nil, nil
}

// An IP literal in a domain-typed address must not slip past IP-based rules,
// including when WithDialFQDN leaves name resolution to the dialer.
func TestDomainTypedIPLiteralReachesRulesAsIP(t *testing.T) {
	for _, dialFQDN := range []bool{false, true} {
		rule := recordRule{seen: make(chan protocol.AddrSpec, 1)}
		socksAddr, stop := startSocks5(t,
			server.WithRule(rule),
			server.WithResolver(failResolver{t}),
			server.WithDialFQDN(dialFQDN),
		)
		literal := "127.0.0.1"
		request := append([]byte{protocol.VersionSocks5, protocol.CommandConnect, 0, protocol.ATYPDomain, byte(len(literal))}, literal...)
		_, rep := socksRequest(t, socksAddr, append(request, 0, 80))
		require.Equal(t, protocol.RepRuleFailure, rep.Response)
		dest := <-rule.seen
		require.True(t, net.IPv4(127, 0, 0, 1).Equal(dest.IP), "dialFQDN=%v: rule saw IP %v", dialFQDN, dest.IP)
		stop()
	}
}

// An extension command reaches its handler with the name unresolved, as
// Tor's RESOLVE (0xF0) needs.
func TestExtensionCommand(t *testing.T) {
	const resolve = 0xF0
	socksAddr, stop := startSocks5(t,
		server.WithResolver(failResolver{t}),
		server.WithCommandHandle(resolve, func(_ context.Context, w io.Writer, req *handler.Request) error {
			if req.DestAddr.FQDN != "host.example" || req.DestAddr.IP != nil {
				return server.SendReply(w, protocol.RepHostUnreachable, nil)
			}
			return server.SendReply(w, protocol.RepSuccess, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7)})
		}),
	)
	defer stop()

	conn, err := net.Dial("tcp", socksAddr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	cli := client.New()
	_, err = cli.Handshake(t.Context(), conn, nil)
	require.NoError(t, err)
	rep, err := cli.Request(t.Context(), conn, resolve, protocol.AddrSpec{FQDN: "host.example", AddrType: protocol.ATYPDomain})
	require.NoError(t, err)
	require.True(t, net.IPv4(192, 0, 2, 7).Equal(rep.BndAddr.IP))

	_, rep = socksRequest(t, socksAddr, []byte{protocol.VersionSocks5, 0xF1, 0, protocol.ATYPIPv4, 0, 0, 0, 0, 0, 0})
	require.Equal(t, protocol.RepCommandNotSupported, rep.Response)
}

// stallBackend accepts one connection, writes a byte every tick for the
// given number of ticks, then stays silent with the connection open.
func stallBackend(t *testing.T, ticks int, tick time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold); _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		for range ticks {
			if _, err := conn.Write([]byte{'.'}); err != nil {
				return
			}
			select {
			case <-time.After(tick):
			case <-hold:
				return
			}
		}
		<-hold
	}()
	return ln.Addr().String()
}

// One direction carrying data keeps the tunnel alive although the other is
// silent; the limit applies once both are.
func TestTCPIdleTimeout(t *testing.T) {
	const idle = 300 * time.Millisecond
	const ticks, tick = 18, 50 * time.Millisecond // 900 ms of one-way traffic
	backend, err := net.ResolveTCPAddr("tcp", stallBackend(t, ticks, tick))
	require.NoError(t, err)
	socksAddr, stop := startSocks5(t, server.WithTCPIdleTimeout(idle))
	defer stop()

	request := append([]byte{protocol.VersionSocks5, protocol.CommandConnect, 0, protocol.ATYPIPv4}, backend.IP.To4()...)
	conn, rep := socksRequest(t, socksAddr, append(request, byte(backend.Port>>8), byte(backend.Port)))
	require.Equal(t, protocol.RepSuccess, rep.Response)

	start := time.Now()
	require.NoError(t, conn.SetDeadline(start.Add(10*time.Second)))
	received, err := io.Copy(io.Discard, conn)
	require.NoError(t, err, "the proxy must close the idle tunnel")
	require.EqualValues(t, ticks, received, "one-way traffic was cut short")
	require.GreaterOrEqual(t, time.Since(start), time.Duration(ticks-1)*tick+idle)
}

type userTraffic struct {
	server.CounterMetrics
	done chan [2]int64
	user chan string
}

func (m *userTraffic) RelayBytes(req *handler.Request, sent, received int64) {
	m.user <- req.AuthContext.Payload["username"]
	m.done <- [2]int64{sent, received}
}

// Relay volume is attributed to the request, split by direction, so an
// operator can account traffic per user.
func TestRelayBytesIdentifyUserAndDirection(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = backend.Close() }()
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if _, err := io.ReadFull(conn, make([]byte, 3)); err == nil {
			_, _ = conn.Write([]byte("seven!!"))
		}
	}()
	metrics := &userTraffic{done: make(chan [2]int64, 1), user: make(chan string, 1)}
	socksAddr, stop := startSocks5(t,
		server.WithCredential(auth.StaticCredentials{"alice": "s3cret"}),
		server.WithMetrics(metrics),
	)
	defer stop()

	dialer, err := client.NewDialer("socks5://alice:s3cret@" + socksAddr)
	require.NoError(t, err)
	conn, err := dialer.Dial("tcp", backend.Addr().String())
	require.NoError(t, err)
	_, err = conn.Write([]byte("abc"))
	require.NoError(t, err)
	reply, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.Equal(t, "seven!!", string(reply))
	require.NoError(t, conn.Close())

	require.Equal(t, "alice", <-metrics.user)
	require.Equal(t, [2]int64{3, 7}, <-metrics.done)
}

// The relay takes CloseWrite as the ability to pass EOF on. Link-quality
// tracking must not give that ability to a connection that lacks it, or a
// half-closed tunnel waits forever for a peer that never saw the EOF.
func TestLinkQualityKeepsHalfCloseTruthful(t *testing.T) {
	type closeWriter interface{ CloseWrite() error }
	near, far := net.Pipe()
	defer func() { _ = near.Close(); _ = far.Close() }()
	_, ok := linkquality.WrapConn(near, nil).(closeWriter)
	require.False(t, ok, "a wrapped net.Pipe claims it can half-close")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	tcp, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = tcp.Close() }()
	_, ok = linkquality.WrapConn(tcp, nil).(closeWriter)
	require.True(t, ok, "a wrapped TCP connection lost its half-close")

	// End to end: the client half-closes, the dialed pipe cannot, and the
	// tunnel must still end.
	backendGotEOF := make(chan struct{})
	socksAddr, stop := startSocks5(t,
		server.WithLinkQuality(linkquality.NewTracker(linkquality.Metadata{})),
		server.WithDial(func(context.Context, string, string) (net.Conn, error) {
			near, far := net.Pipe()
			go func() {
				_, _ = io.Copy(io.Discard, far)
				close(backendGotEOF)
				_ = far.Close()
			}()
			return near, nil
		}),
	)
	defer stop()
	conn, rep := socksRequest(t, socksAddr, []byte{
		protocol.VersionSocks5, protocol.CommandConnect, 0, protocol.ATYPIPv4, 192, 0, 2, 1, 0, 80,
	})
	require.Equal(t, protocol.RepSuccess, rep.Response)
	require.NoError(t, conn.(*net.TCPConn).CloseWrite())
	select {
	case <-backendGotEOF:
	case <-time.After(3 * time.Second):
		t.Fatal("the dialed connection never saw the client's EOF")
	}
}
