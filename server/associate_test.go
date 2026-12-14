package server

import (
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/internal/protocol"
	"github.com/stretchr/testify/require"
)

type singleWorkerPool struct {
	jobs chan func()
	done chan struct{}
}

func newSingleWorkerPool() *singleWorkerPool {
	p := &singleWorkerPool{jobs: make(chan func(), 8), done: make(chan struct{})}
	go func() {
		defer close(p.done)
		for f := range p.jobs {
			f()
		}
	}()
	return p
}

func (p *singleWorkerPool) Submit(f func()) error {
	select {
	case p.jobs <- f:
		return nil
	case <-p.done:
		return net.ErrClosed
	}
}

func (p *singleWorkerPool) close() {
	close(p.jobs)
	<-p.done
}

func TestAssociateChildWorkDoesNotDeadlockGPool(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	go func() {
		buf := make([]byte, 256)
		for {
			n, addr, err := backend.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteToUDP(buf[:n], addr)
		}
	}()

	pool := newSingleWorkerPool()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	srv := New(WithGPool(pool))
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(listener)
	}()

	ctrl, err := net.Dial("tcp4", listener.Addr().String())
	require.NoError(t, err)
	_ = ctrl.SetDeadline(time.Now().Add(3 * time.Second))
	t.Cleanup(func() {
		_ = ctrl.Close()
		_ = listener.Close()
		<-serveDone
		pool.close()
	})

	_, err = ctrl.Write([]byte{protocol.VersionSocks5, 1, protocol.MethodNoAuth})
	require.NoError(t, err)
	methodReply := make([]byte, 2)
	_, err = io.ReadFull(ctrl, methodReply)
	require.NoError(t, err)

	request := protocol.Request{
		Version: protocol.VersionSocks5,
		Command: protocol.CommandAssociate,
		DstAddr: protocol.AddrSpec{IP: net.IPv4zero, AddrType: protocol.ATYPIPv4},
	}
	_, err = ctrl.Write(request.Bytes())
	require.NoError(t, err)
	reply, err := protocol.ParseReply(ctrl)
	require.NoError(t, err)

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	payload := []byte("pool-worker-must-not-block-udp")
	datagram := protocol.Datagram{
		DstAddr: protocol.AddrSpec{IP: backend.LocalAddr().(*net.UDPAddr).IP, Port: backend.LocalAddr().(*net.UDPAddr).Port, AddrType: protocol.ATYPIPv4},
		Data:    payload,
	}
	_, err = client.WriteToUDP(datagram.Bytes(), &net.UDPAddr{IP: reply.BndAddr.IP, Port: reply.BndAddr.Port})
	require.NoError(t, err)

	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 512)
	n, _, err := client.ReadFromUDP(buf)
	require.NoError(t, err, "ASSOCIATE UDP loop and target pipe must run outside the single-worker pool")
	got, err := protocol.ParseDatagram(buf[:n])
	require.NoError(t, err)
	require.Equal(t, payload, got.Data)
}

func TestUDPWildcardUsesControlPeer(t *testing.T) {
	match := udpSourceMatcher(&handler.Request{
		RemoteAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)},
		DestAddr:   &protocol.AddrSpec{IP: net.IPv6zero, Port: 0},
	})
	require.True(t, match(netip.MustParseAddrPort("127.0.0.1:1234")))
	require.False(t, match(netip.MustParseAddrPort("127.0.0.2:1234")))
}

func TestUDPBindIPDoesNotRequireSecondOption(t *testing.T) {
	want := net.IPv4(127, 0, 0, 2)
	srv := New(WithBindIP(want))
	addr := srv.udpBindAddrForAssociate(&handler.Request{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}})
	require.True(t, addr.IP.Equal(want), "UDP bind address = %v, want %v", addr.IP, want)
}

func TestUDPPeerDeleteKeepsReplacement(t *testing.T) {
	key := udpFlowKey{src: netip.MustParseAddrPort("127.0.0.1:1000")}
	oldPeer := &udpPeer{}
	newPeer := &udpPeer{}
	peers := &udpPeerTable{}

	peers.store(key, oldPeer)
	peers.delete(key, oldPeer)
	peers.store(key, newPeer)
	peers.delete(key, oldPeer) // delayed cleanup from the old peer's goroutine

	got, ok := peers.load(key)
	require.True(t, ok, "stale cleanup must not remove the replacement peer")
	require.Same(t, newPeer, got)
	require.Equal(t, 1, peers.len())
}

type smallBufferPool struct {
	puts atomic.Int32
}

func (p *smallBufferPool) Get() []byte { return make([]byte, 0, 1) }
func (p *smallBufferPool) Put(b []byte) {
	if cap(b) != 1 {
		panic("unexpected buffer returned to pool")
	}
	p.puts.Add(1)
}

func TestPipeUDPFromTargetSmallPoolDoesNotPanic(t *testing.T) {
	pool := &smallBufferPool{}
	srv := New(WithBufferPool(pool))
	bind, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = bind.Close() })

	local, remote := net.Pipe()
	_ = remote.Close()
	key := udpFlowKey{src: netip.MustParseAddrPort("127.0.0.1:1000")}
	srv.pipeUDPFromTarget(bind, &udpPeerTable{}, key, &udpPeer{conn: local}, make([]byte, 8), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1000}, nil)
	require.EqualValues(t, udpBatchInitial, pool.puts.Load(), "temporary oversized buffers must not be returned to the undersized pool")
}
