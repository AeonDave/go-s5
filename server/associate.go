package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/internal/protocol"
)

func (sf *Server) handleAssociate(ctx context.Context, writer io.Writer, request *handler.Request) error {
	udpAddr := sf.udpBindAddrForAssociate(request)
	if sf.udpFullCone {
		// The outbound socket must reach any destination, so it binds the
		// WithBindIP address or the wildcard, and the client's socket follows:
		// Windows lets a wildcard and a specific address share a port, which
		// would silently split one endpoint's traffic between two sockets.
		udpAddr = &net.UDPAddr{IP: sf.bindIP}
	}
	// bindLn faces the client. With WithUDPFullCone, out faces every
	// destination; otherwise each flow dials its own socket.
	var bindLn, out *net.UDPConn
	err := sf.listenInRange(func(port int) (err error) {
		bindLn, err = net.ListenUDP("udp", &net.UDPAddr{IP: udpAddr.IP, Port: port})
		return err
	})
	if err == nil && sf.udpFullCone {
		err = sf.listenInRange(func(port int) (err error) {
			out, err = net.ListenUDP("udp", &net.UDPAddr{IP: udpAddr.IP, Port: port})
			return err
		})
	}
	closeSockets := func() {
		for _, socket := range []*net.UDPConn{bindLn, out} {
			if socket != nil {
				sf.closeIgnoreErr("udp socket", socket)
			}
		}
	}
	if err != nil {
		closeSockets()
		if err := SendReply(writer, protocol.RepServerFailure, nil); err != nil {
			return fmt.Errorf(fmtFailedSendReply, err)
		}
		return fmt.Errorf("listen udp failed: %w", err)
	}

	if err = SendReply(writer, protocol.RepSuccess, sf.advertised(bindLn.LocalAddr(), request)); err != nil {
		closeSockets()
		return fmt.Errorf(fmtFailedSendReply, err)
	}

	// The control connection owns the association. Join all UDP work before
	// the request (and its pooled reader) can be released.
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		if out != nil {
			sf.relayFullCone(ctx, bindLn, out, request)
		} else {
			sf.udpAssociateLoop(ctx, bindLn, request)
		}
	})
	err = drainAssociateControl(request.Reader)
	cancel()
	closeSockets()
	wg.Wait()
	return err
}

func (sf *Server) udpBindAddrForAssociate(request *handler.Request) *net.UDPAddr {
	if sf.bindIP != nil {
		return &net.UDPAddr{IP: sf.bindIP}
	}
	if tcpLocal, ok := request.LocalAddr.(*net.TCPAddr); ok && tcpLocal != nil {
		return &net.UDPAddr{IP: tcpLocal.IP, Port: 0}
	}
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

// udpSourceMatcher precomputes the expected-source check so the per-datagram
// hot path compares netip values instead of converting net.IP every packet.
func udpSourceMatcher(request *handler.Request) func(netip.AddrPort) bool {
	expect := request.DestAddr
	expectAddr, _ := netip.AddrFromSlice(expect.IP)
	expectAddr = expectAddr.Unmap()
	// RFC 1928 §7: an unspecified address is not permission to accept
	// datagrams from arbitrary hosts. Use the control connection's peer IP.
	// Only a peer without one (a Unix socket, an in-memory transport) leaves
	// nothing to check against.
	if !expectAddr.IsValid() || expectAddr.IsUnspecified() {
		if peer, ok := addrPortOf(request.RemoteAddr); ok {
			expectAddr = peer.Addr()
		}
	}
	expectPort := expect.Port
	return func(src netip.AddrPort) bool {
		if expectAddr.IsValid() && !expectAddr.IsUnspecified() && expectAddr != src.Addr().Unmap() {
			return false
		}
		return expectPort == 0 || expectPort == int(src.Port())
	}
}

func (sf *Server) udpAssociateLoop(ctx context.Context, bindLn *net.UDPConn, request *handler.Request) {
	conns := &udpPeerTable{}
	resolvedCache := &sync.Map{}

	bb := sf.newUDPBatchBufs()
	sizes := make([]int, udpBatchSize)
	addrs := make([]netip.AddrPort, udpBatchSize)
	bc := newUDPBatchConn(bindLn)

	defer bb.release()
	defer conns.workers.Wait()

	stop := sf.startUDPIdleReaper(conns, resolvedCache)
	if stop != nil {
		defer stop()
	}

	srcOK := udpSourceMatcher(request)

	for {
		n, err := bc.readBatch(bb.bufs, sizes, addrs)
		if err != nil {
			if isEOFOrClosed(err) {
				return
			}
			continue
		}
		var relayed int64
		for i := range n {
			if !srcOK(addrs[i]) {
				continue
			}
			pk, perr := protocol.ParseDatagram(bb.bufs[i][:sizes[i]])
			if perr != nil || pk.RSV != 0 {
				continue
			}
			if pk.DstAddr.AddrType == protocol.ATYPDomain && pk.DstAddr.FQDN == "" {
				continue // would dial the proxy host itself
			}
			if pk.Frag != 0 { // drop fragmented UDP datagrams
				sf.logger.Errorf("drop fragmented UDP datagram: frag=%d from %s", pk.Frag, addrs[i])
				continue
			}
			relayed += sf.handleUDPDatagram(ctx, bindLn, conns, resolvedCache, addrs[i], pk, request)
		}
		if sf.metrics != nil && relayed > 0 {
			sf.metrics.RelayBytes(request, relayed, 0)
		}
		bb.onRead(n)
	}
}

func (sf *Server) handleUDPDatagram(ctx context.Context, bindLn *net.UDPConn, conns *udpPeerTable, resolvedCache *sync.Map, srcAddr netip.AddrPort, pk protocol.Datagram, request *handler.Request) int64 {
	dstAddr := pk.DstAddr
	if dstAddr.FQDN != "" {
		flowKey := udpFlowKeyFor(srcAddr, &dstAddr)
		dstAddr = sf.resolveUDPDest(ctx, resolvedCache, flowKey, dstAddr, time.Now().UnixNano())
	}

	key := udpFlowKeyFor(srcAddr, &dstAddr)
	p, ok := conns.load(key)
	if !ok {
		if sf.udpMaxPeers > 0 && conns.len() >= sf.udpMaxPeers {
			return 0
		}
		networks, addr := selectUDPDial(srcAddr, &dstAddr)
		var target net.Conn
		var err error
		for _, network := range networks {
			target, err = sf.dialOut(ctx, network, addr, request)
			if err == nil {
				break
			}
		}
		if err != nil {
			sf.logger.Errorf("connect to %v failed, %v", pk.DstAddr, err)
			return 0
		}
		p = &udpPeer{conn: target}
		p.lastSeen.Store(time.Now().UnixNano())
		conns.store(key, p)
		header := pk.Header()
		conns.workers.Go(func() {
			// Cancellation must also unblock an in-progress write in the
			// association loop, even when the dialer supplied a custom conn.
			stop := context.AfterFunc(ctx, func() { _ = target.Close() })
			defer stop()
			sf.pipeUDPFromTarget(bindLn, conns, key, p, header, net.UDPAddrFromAddrPort(srcAddr), request)
		})
	}

	n, err := p.conn.Write(pk.Data)
	if err != nil || n != len(pk.Data) {
		sf.logger.Errorf("UDP write to %v: %d/%d bytes, %v", dstAddr, n, len(pk.Data), err)
		conns.delete(key, p)
		sf.closeIgnoreErr(nameUDPTarget, p.conn)
		return 0
	}
	p.lastSeen.Store(time.Now().UnixNano())
	return int64(n)
}

func selectUDPDial(srcAddr netip.AddrPort, dstAddr *protocol.AddrSpec) (networks []string, addr string) {
	addr = dstAddr.String()

	switch dstAddr.AddrType {
	case protocol.ATYPIPv4:
		networks = []string{"udp4"}
	case protocol.ATYPIPv6:
		networks = []string{"udp6"}
	default:
		if srcAddr.Addr().Unmap().Is4() {
			networks = []string{"udp4", "udp6"}
		} else {
			networks = []string{"udp6", "udp4"}
		}
	}

	return
}

// pipeUDPFromTarget relays target->client. The fixed SOCKS UDP header for the
// flow is pre-written into the head of every batch buffer and reads land
// directly after it, so each relayed datagram is assembled without copying the
// payload. On Linux, reads from the target and writes to the client batch via
// recvmmsg/sendmmsg.
func (sf *Server) pipeUDPFromTarget(bindLn *net.UDPConn, conns *udpPeerTable, connKey udpFlowKey, peer *udpPeer, header []byte, clientAddr *net.UDPAddr, request *handler.Request) {
	target := peer.conn
	hlen := len(header)
	bb := sf.newUDPBatchBufs()
	payloads := make([][]byte, 0, udpBatchSize)
	packets := make([][]byte, udpBatchSize)
	// syncViews pre-writes the flow's fixed SOCKS UDP header into each newly
	// posted buffer and exposes the area after it as the read target.
	syncViews := func() {
		for i := len(payloads); i < len(bb.bufs); i++ {
			copy(bb.bufs[i], header)
			payloads = append(payloads, bb.bufs[i][hlen:])
		}
	}
	syncViews()
	defer func() {
		sf.closeIgnoreErr(nameUDPTarget, target)
		conns.delete(connKey, peer)
		bb.release()
	}()

	tr := newUDPTargetReader(target)
	out := newUDPBatchConn(bindLn)
	sizes := make([]int, udpBatchSize)

	for {
		n, err := tr.readBatch(payloads, sizes)
		if err != nil {
			if !isEOFOrClosed(err) {
				sf.logger.Errorf("read data from remote %s failed, %v", target.RemoteAddr().String(), err)
			}
			return
		}
		if n <= 0 {
			continue
		}
		if p, ok := conns.load(connKey); ok && p == peer {
			p.lastSeen.Store(time.Now().UnixNano())
		}
		var relayed int64
		for i := range n {
			packets[i] = bb.bufs[i][:hlen+sizes[i]]
			relayed += int64(sizes[i])
		}
		if err := out.writeBatch(packets[:n], clientAddr); err != nil {
			sf.logger.Errorf("write data to client %s failed, %v", clientAddr, err)
			return
		}
		if sf.metrics != nil && relayed > 0 {
			sf.metrics.RelayBytes(request, 0, relayed)
		}
		if bb.onRead(n) {
			syncViews()
		}
	}
}

// drainAssociateControl keeps reading the TCP control connection until the
// client closes it. RFC 1928 defines no payload on this channel, so a tiny
// stack buffer suffices: no pooled buffer is pinned per association.
func drainAssociateControl(r io.Reader) error {
	var b [128]byte
	for {
		if _, err := r.Read(b[:]); err != nil {
			if isEOFOrClosed(err) {
				return nil
			}
			return err
		}
	}
}
