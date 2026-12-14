package server

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/internal/protocol"
)

// udpRebindAfter is how long a full-cone client must stay silent before its
// UDP endpoint may change.
const udpRebindAfter = 30 * time.Second

// udpHeaderMax is the largest SOCKS UDP header for an IP source: RSV, FRAG,
// ATYP, an IPv6 address and the port.
const udpHeaderMax = 4 + net.IPv6len + 2

// relayFullCone serves an association through the single socket out: every
// destination sees the same source endpoint, and whatever any remote host
// sends to it is forwarded to the client (see WithUDPFullCone).
func (sf *Server) relayFullCone(ctx context.Context, bindLn, out *net.UDPConn, request *handler.Request) {
	// The client's UDP endpoint is the source of its first valid datagram.
	// It may move, as a NAT rebinding makes it, only once it has been silent
	// for udpRebindAfter: another process behind the client's IP must not be
	// able to take over the inbound traffic of a live association.
	var client atomic.Pointer[netip.AddrPort]
	var lastSeen time.Time
	resolved := &sync.Map{}
	reaper := &udpPeerTable{}
	defer reaper.workers.Wait()
	if stop := sf.startUDPIdleReaper(reaper, resolved); stop != nil {
		defer stop()
	}

	var inbound sync.WaitGroup
	defer inbound.Wait()
	inbound.Go(func() { sf.coneToClient(bindLn, out, &client, request) })

	buf := make([]byte, udpBufferSize)
	srcOK := udpSourceMatcher(request)
	for {
		n, src, err := bindLn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if isEOFOrClosed(err) {
				return
			}
			continue
		}
		if !srcOK(src) {
			continue
		}
		pk, perr := protocol.ParseDatagram(buf[:n])
		if perr != nil || pk.RSV != 0 || pk.Frag != 0 {
			continue
		}
		now := time.Now()
		if known := client.Load(); known == nil || *known != src {
			if known != nil && now.Sub(lastSeen) < udpRebindAfter {
				continue
			}
			current := src // escapes only when the endpoint changes
			client.Store(&current)
		}
		lastSeen = now
		dst := pk.DstAddr
		if dst.AddrType == protocol.ATYPDomain {
			if dst.FQDN == "" {
				continue // would address the proxy host itself
			}
			dst = sf.resolveUDPDest(ctx, resolved, udpFlowKeyFor(netip.AddrPort{}, &dst), dst, now.UnixNano())
		}
		ip, ok := netip.AddrFromSlice(dst.IP)
		if !ok {
			continue
		}
		if _, err := out.WriteToUDPAddrPort(pk.Data, netip.AddrPortFrom(ip.Unmap(), uint16(dst.Port))); err != nil {
			sf.logger.Errorf("UDP write to %v failed, %v", pk.DstAddr, err)
			continue
		}
		if sf.metrics != nil {
			sf.metrics.RelayBytes(request, int64(len(pk.Data)), 0)
		}
	}
}

// coneToClient forwards what arrives on out to the client, prefixed with the
// SOCKS UDP header naming the sender. Each datagram is read just behind the
// space its header needs, so it leaves without being copied.
func (sf *Server) coneToClient(bindLn, out *net.UDPConn, client *atomic.Pointer[netip.AddrPort], request *handler.Request) {
	buf := make([]byte, udpHeaderMax+udpBufferSize)
	for {
		n, from, err := out.ReadFromUDPAddrPort(buf[udpHeaderMax:])
		if err != nil {
			if isEOFOrClosed(err) {
				return
			}
			continue
		}
		to := client.Load()
		if to == nil {
			continue
		}
		addr := from.Addr().Unmap()
		head := buf[udpHeaderMax-(4+addr.BitLen()/8+2) : udpHeaderMax]
		head[0], head[1], head[2] = 0, 0, 0 // RSV, FRAG
		if addr.Is4() {
			ip := addr.As4()
			head[3] = protocol.ATYPIPv4
			copy(head[4:], ip[:])
		} else {
			ip := addr.As16()
			head[3] = protocol.ATYPIPv6
			copy(head[4:], ip[:])
		}
		binary.BigEndian.PutUint16(head[len(head)-2:], from.Port())
		if _, err := bindLn.WriteToUDPAddrPort(buf[udpHeaderMax-len(head):udpHeaderMax+n], *to); err != nil {
			if isEOFOrClosed(err) {
				return
			}
			continue
		}
		if sf.metrics != nil {
			sf.metrics.RelayBytes(request, 0, int64(n))
		}
	}
}
