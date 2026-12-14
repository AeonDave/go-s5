package socks5_test

import (
	"context"
	"net"
	"testing"
	"time"

	client "github.com/AeonDave/go-s5/client"
	"github.com/AeonDave/go-s5/internal/protocol"
	server "github.com/AeonDave/go-s5/server"

	"github.com/stretchr/testify/require"
)

// observer is a UDP endpoint that echoes each datagram and reports where it
// came from: the proxy's public endpoint for that flow.
func observer(t *testing.T) (*net.UDPConn, <-chan *net.UDPAddr) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	seen := make(chan *net.UDPAddr, 4)
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			seen <- from
			_, _ = conn.WriteToUDP(buf[:n], from)
		}
	}()
	return conn, seen
}

// Full cone: one public endpoint for every destination, reachable by a host
// the client never contacted.
func TestUDPFullCone(t *testing.T) {
	socksAddr, stop := startSocks5(t, server.WithUDPFullCone(true), server.WithMetrics(&server.CounterMetrics{}))
	defer stop()
	dialer, err := client.NewDialer("socks5://" + socksAddr)
	require.NoError(t, err)
	pc, err := dialer.ListenPacket(context.Background())
	require.NoError(t, err)
	defer func() { _ = pc.Close() }()
	require.NoError(t, pc.SetDeadline(time.Now().Add(5*time.Second)))

	buf := make([]byte, 64)
	var mapped *net.UDPAddr
	for _, payload := range []string{"first", "second"} {
		remote, seen := observer(t)
		_, err = pc.WriteTo([]byte(payload), remote.LocalAddr())
		require.NoError(t, err)
		n, from, err := pc.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, payload, string(buf[:n]))
		require.Equal(t, remote.LocalAddr().String(), from.String())
		endpoint := <-seen
		if mapped == nil {
			mapped = endpoint
		}
		require.Equal(t, mapped.Port, endpoint.Port, "every destination must see the same source port")
	}

	stranger, _ := observer(t)
	_, err = stranger.WriteToUDP([]byte("unsolicited"), mapped)
	require.NoError(t, err)
	n, from, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "unsolicited", string(buf[:n]))
	require.Equal(t, stranger.LocalAddr().String(), from.String())
}

// Without full cone a host the client never contacted cannot reach it.
func TestUDPDefaultRejectsUnsolicitedHosts(t *testing.T) {
	socksAddr, stop := startSocks5(t)
	defer stop()
	dialer, err := client.NewDialer("socks5://" + socksAddr)
	require.NoError(t, err)
	pc, err := dialer.ListenPacket(context.Background())
	require.NoError(t, err)
	defer func() { _ = pc.Close() }()

	remote, seen := observer(t)
	_, err = pc.WriteTo([]byte("hello"), remote.LocalAddr())
	require.NoError(t, err)
	mapped := <-seen
	buf := make([]byte, 64)
	require.NoError(t, pc.SetDeadline(time.Now().Add(5*time.Second)))
	_, _, err = pc.ReadFrom(buf)
	require.NoError(t, err)

	stranger, _ := observer(t)
	_, err = stranger.WriteToUDP([]byte("unsolicited"), mapped)
	require.NoError(t, err)
	require.NoError(t, pc.SetDeadline(time.Now().Add(200*time.Millisecond)))
	_, _, err = pc.ReadFrom(buf)
	require.Error(t, err, "a datagram from an uncontacted host was relayed")
}

// A firewalled or port-mapped server confines its relay sockets to a known
// range and reports the address clients can actually reach.
func TestBindPortsAndAdvertiseIP(t *testing.T) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	require.NoError(t, probe.Close())

	public := net.IPv4(203, 0, 113, 7)
	socksAddr, stop := startSocks5(t, server.WithBindPorts(port, port), server.WithAdvertiseIP(public))
	defer stop()
	associate := []byte{protocol.VersionSocks5, protocol.CommandAssociate, 0, protocol.ATYPIPv4, 0, 0, 0, 0, 0, 0}

	_, rep := socksRequest(t, socksAddr, associate)
	require.Equal(t, protocol.RepSuccess, rep.Response)
	require.True(t, public.Equal(rep.BndAddr.IP), "advertised %v", rep.BndAddr.IP)
	require.EqualValues(t, port, rep.BndAddr.Port)

	// The only port of the range is taken by the first association.
	_, rep = socksRequest(t, socksAddr, associate)
	require.Equal(t, protocol.RepServerFailure, rep.Response)
}

// associateRaw opens an association and returns the relay endpoint from the
// reply, exactly as the server advertised it.
func associateRaw(t *testing.T, socksAddr string) *net.UDPAddr {
	t.Helper()
	_, rep := socksRequest(t, socksAddr, []byte{
		protocol.VersionSocks5, protocol.CommandAssociate, 0, protocol.ATYPIPv4, 0, 0, 0, 0, 0, 0,
	})
	require.Equal(t, protocol.RepSuccess, rep.Response)
	return &net.UDPAddr{IP: rep.BndAddr.IP, Port: rep.BndAddr.Port}
}

func socksDatagram(t *testing.T, dst net.Addr, payload string) []byte {
	t.Helper()
	dg, err := protocol.NewDatagram(dst.String(), []byte(payload))
	require.NoError(t, err)
	return dg.Bytes()
}

func udpSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	return conn
}

// The two sockets of a full-cone association must never share a port, also
// where the system would let a wildcard and a specific address do so, and
// the reply must name an address the client can send to.
func TestUDPFullConeWithinPortRange(t *testing.T) {
	var first uint16
	for first == 0 {
		a, err := net.ListenUDP("udp", &net.UDPAddr{})
		require.NoError(t, err)
		port := a.LocalAddr().(*net.UDPAddr).Port
		if b, err := net.ListenUDP("udp", &net.UDPAddr{Port: port + 1}); err == nil {
			first = uint16(port)
			_ = b.Close()
		}
		_ = a.Close()
	}
	socksAddr, stop := startSocks5(t, server.WithUDPFullCone(true), server.WithBindPorts(first, first+1))
	defer stop()

	relay := associateRaw(t, socksAddr)
	require.True(t, relay.IP.IsLoopback(), "advertised relay %v is not where the client reached the proxy", relay.IP)
	remote, seen := observer(t)
	client := udpSocket(t)
	_, err := client.WriteToUDP(socksDatagram(t, remote.LocalAddr(), "ranged"), relay)
	require.NoError(t, err)
	require.NotEqual(t, relay.Port, (<-seen).Port, "both sockets of the association share a port")
	buf := make([]byte, 64)
	n, _, err := client.ReadFromUDP(buf)
	require.NoError(t, err, "the echo did not come back through the relay")
	require.Equal(t, "ranged", string(buf[n-len("ranged"):n]))
}

// Another process behind the client's IP must not take over the inbound
// traffic of a live full-cone association.
func TestUDPFullConeKeepsClientEndpoint(t *testing.T) {
	socksAddr, stop := startSocks5(t, server.WithUDPFullCone(true))
	defer stop()
	relay := associateRaw(t, socksAddr)
	remote, seen := observer(t)
	client, sibling := udpSocket(t), udpSocket(t)

	_, err := client.WriteToUDP(socksDatagram(t, remote.LocalAddr(), "mine"), relay)
	require.NoError(t, err)
	mapped := <-seen
	buf := make([]byte, 64)
	_, _, err = client.ReadFromUDP(buf)
	require.NoError(t, err)

	_, err = sibling.WriteToUDP(socksDatagram(t, remote.LocalAddr(), "hijack"), relay)
	require.NoError(t, err)
	_, err = remote.WriteToUDP([]byte("for the client"), mapped)
	require.NoError(t, err)
	n, _, err := client.ReadFromUDP(buf)
	require.NoError(t, err, "inbound traffic left the client")
	require.Equal(t, "for the client", string(buf[n-len("for the client"):n]))
	select {
	case from := <-seen:
		t.Fatalf("the sibling's datagram was relayed (seen from %v)", from)
	default:
	}
}

// A dialed UDP connection has one remote endpoint: what a full-cone proxy
// relays from other hosts must not be read as coming from it.
func TestDialedUDPIgnoresOtherSenders(t *testing.T) {
	socksAddr, stop := startSocks5(t, server.WithUDPFullCone(true))
	defer stop()
	dialer, err := client.NewDialer("socks5://" + socksAddr)
	require.NoError(t, err)
	remote, seen := observer(t)
	conn, err := dialer.Dial("udp", remote.LocalAddr().String())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	mapped := <-seen
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "hello", string(buf[:n]))

	// Loopback keeps order: the stranger's datagram is queued first.
	stranger := udpSocket(t)
	_, err = stranger.WriteToUDP([]byte("forged"), mapped)
	require.NoError(t, err)
	_, err = remote.WriteToUDP([]byte("genuine"), mapped)
	require.NoError(t, err)
	n, err = conn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "genuine", string(buf[:n]))
}

// SOCKS5 datagrams do not travel through the TCP chain, so UDP behind two
// proxies cannot work and must say so instead of losing every datagram.
func TestDialerUDPNeedsSingleProxy(t *testing.T) {
	dialer, err := client.NewDialer("socks5://127.0.0.1:1", "socks5://127.0.0.1:2")
	require.NoError(t, err)
	_, err = dialer.ListenPacket(context.Background())
	require.ErrorContains(t, err, "exactly one proxy")
	_, err = dialer.Dial("udp", "192.0.2.1:53")
	require.ErrorContains(t, err, "exactly one proxy")
}
