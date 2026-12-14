package client

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/protocol"
)

// fakeRelay answers one ASSOCIATE on a loopback TCP listener with bnd, then
// hands the request it received to the test.
func fakeRelay(t *testing.T, bnd protocol.AddrSpec) (net.Conn, <-chan protocol.Request) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan protocol.Request, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		t.Cleanup(func() { _ = conn.Close() })
		req, err := protocol.ParseRequest(conn)
		if err != nil {
			return
		}
		got <- req
		reply := protocol.Reply{Version: protocol.VersionSocks5, Response: protocol.RepSuccess, BndAddr: bnd}
		_, _ = conn.Write(reply.Bytes())
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, got
}

// Across NAT the proxy never sees the client's local socket address, so
// advertising it makes address-checking servers drop every datagram.
func TestUDPAssociateAdvertisesZeros(t *testing.T) {
	conn, got := fakeRelay(t, protocol.AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 4000, AddrType: protocol.ATYPIPv4})
	assoc, _, err := New().UDPAssociate(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	defer assoc.Close()
	req := <-got
	if !req.DstAddr.IP.IsUnspecified() || req.DstAddr.Port != 0 {
		t.Fatalf("ASSOCIATE advertised %v, want the all-zero address", req.DstAddr)
	}
}

// A proxy listening on the wildcard address reports a relay of 0.0.0.0:port.
func TestUDPAssociateUnspecifiedRelayMeansProxy(t *testing.T) {
	conn, _ := fakeRelay(t, protocol.AddrSpec{IP: net.IPv4zero, Port: 4000, AddrType: protocol.ATYPIPv4})
	assoc, _, err := New().UDPAssociate(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	defer assoc.Close()
	if got := assoc.RelayAddr.String(); got != "127.0.0.1:4000" {
		t.Fatalf("relay = %s, want the proxy's own address 127.0.0.1:4000", got)
	}
}

func TestAssociationIgnoresForeignSourcesAndFragments(t *testing.T) {
	listen := func() *net.UDPConn {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	relay, intruder := listen(), listen()
	relayAddr := relay.LocalAddr().(*net.UDPAddr)
	conn, _ := fakeRelay(t, protocol.AddrSpec{IP: relayAddr.IP, Port: relayAddr.Port, AddrType: protocol.ATYPIPv4})
	assoc, _, err := New().UDPAssociate(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	defer assoc.Close()
	local := assoc.LocalAddr().(*net.UDPAddr)
	local.IP = net.IPv4(127, 0, 0, 1)

	datagram := func(frag byte, payload string) []byte {
		dg := protocol.Datagram{Frag: frag, Data: []byte(payload), DstAddr: protocol.AddrSpec{
			IP: net.IPv4(192, 0, 2, 1), Port: 53, AddrType: protocol.ATYPIPv4,
		}}
		return dg.Bytes()
	}
	// Loopback delivers in order: the spoofed and fragmented datagrams are
	// queued ahead of the genuine one.
	for _, send := range []struct {
		from *net.UDPConn
		data []byte
	}{
		{intruder, datagram(0, "spoofed")},
		{relay, datagram(1, "fragment")},
		{relay, datagram(0, "genuine")},
	} {
		if _, err := send.from.WriteToUDP(send.data, local); err != nil {
			t.Fatal(err)
		}
	}

	_ = assoc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, from, err := assoc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[:n]); got != "genuine" {
		t.Fatalf("payload = %q, want only the relay's unfragmented datagram", got)
	}
	if from.String() != relayAddr.String() {
		t.Fatalf("from = %s, want relay %s", from, relayAddr)
	}
}
