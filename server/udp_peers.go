package server

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AeonDave/go-s5/internal/protocol"
)

// udpResolveTTL bounds how long a per-flow FQDN resolution is reused before a
// fresh lookup. Within the TTL, datagrams skip the resolver entirely.
const udpResolveTTL = 30 * time.Second

type udpPeer struct {
	conn     net.Conn
	lastSeen atomic.Int64 // unix nano
}

// udpFlowKey identifies a client->destination UDP flow without allocating
// per-packet strings. For IP destinations dst carries the resolved address;
// for unresolved FQDN flows fqdn is set and dst holds only the port.
type udpFlowKey struct {
	src  netip.AddrPort
	dst  netip.AddrPort
	fqdn string
}

func udpFlowKeyFor(src netip.AddrPort, dst *protocol.AddrSpec) udpFlowKey {
	key := udpFlowKey{src: src}
	if a, ok := netip.AddrFromSlice(dst.IP); ok {
		key.dst = netip.AddrPortFrom(a.Unmap(), uint16(dst.Port))
	} else {
		key.fqdn = dst.FQDN
		key.dst = netip.AddrPortFrom(netip.Addr{}, uint16(dst.Port))
	}
	return key
}

// udpPeerTable wraps sync.Map with an O(1) size counter so per-datagram peer
// limit checks do not scan the whole table.
type udpPeerTable struct {
	peers   sync.Map
	count   atomic.Int64
	workers sync.WaitGroup
}

func (t *udpPeerTable) load(key udpFlowKey) (*udpPeer, bool) {
	v, ok := t.peers.Load(key)
	if !ok {
		return nil, false
	}
	return v.(*udpPeer), true
}

func (t *udpPeerTable) store(key udpFlowKey, p *udpPeer) {
	t.peers.Store(key, p)
	t.count.Add(1)
}

// delete removes key only while it still points at expected, so stale peer
// cleanup cannot erase a replacement and concurrent deletes stay balanced.
func (t *udpPeerTable) delete(key udpFlowKey, expected *udpPeer) bool {
	if t.peers.CompareAndDelete(key, expected) {
		t.count.Add(-1)
		return true
	}
	return false
}

func (t *udpPeerTable) len() int { return int(t.count.Load()) }

func (t *udpPeerTable) rangeAll(f func(key udpFlowKey, p *udpPeer) bool) {
	t.peers.Range(func(k, v any) bool {
		return f(k.(udpFlowKey), v.(*udpPeer))
	})
}

type resolvedEntry struct {
	addr       protocol.AddrSpec
	resolvedAt int64 // unix nano, immutable after creation
	lastSeen   atomic.Int64
}

func newResolvedEntry(addr protocol.AddrSpec, now int64) *resolvedEntry {
	e := &resolvedEntry{addr: addr, resolvedAt: now}
	e.lastSeen.Store(now)
	return e
}

func (sf *Server) startUDPIdleReaper(conns *udpPeerTable, resolvedCache *sync.Map) func() {
	if sf.udpIdleTimeout <= 0 {
		return nil
	}
	stopCh := make(chan struct{})
	ticker := time.NewTicker(max(time.Nanosecond, min(sf.udpIdleTimeout/2, 30*time.Second)))
	conns.workers.Go(func() {
		for {
			select {
			case <-ticker.C:
				deadline := time.Now().Add(-sf.udpIdleTimeout).UnixNano()
				conns.rangeAll(func(key udpFlowKey, p *udpPeer) bool {
					if p.lastSeen.Load() < deadline && conns.delete(key, p) {
						sf.closeIgnoreErr("udp target idle", p.conn)
					}
					return true
				})
				if resolvedCache != nil {
					resolvedCache.Range(func(key, value any) bool {
						if entry, ok := value.(*resolvedEntry); ok {
							if entry.lastSeen.Load() < deadline {
								resolvedCache.CompareAndDelete(key, entry)
							}
						}
						return true
					})
				}
			case <-stopCh:
				return
			}
		}
	})
	return func() { ticker.Stop(); close(stopCh) }
}

// resolveUDPDest resolves an FQDN destination, consulting the per-flow cache
// first: within udpResolveTTL no resolver call is made at all, and on resolver
// failure a stale entry keeps the flow alive (DNS blips don't drop traffic).
func (sf *Server) resolveUDPDest(ctx context.Context, resolvedCache *sync.Map, flowKey udpFlowKey, dstAddr protocol.AddrSpec, now int64) protocol.AddrSpec {
	if cached, ok := resolvedCache.Load(flowKey); ok {
		if entry, ok := cached.(*resolvedEntry); ok && now-entry.resolvedAt < int64(udpResolveTTL) {
			entry.lastSeen.Store(now)
			return entry.addr
		}
	}
	_, ip, err := sf.resolver.Resolve(ctx, dstAddr.FQDN)
	if err == nil && ip != nil {
		dstAddr.IP = ip
		dstAddr.AddrType = protocol.AddrTypeFromIP(ip)
		dstAddr.FQDN = ""
		resolvedCache.Store(flowKey, newResolvedEntry(dstAddr, now))
		return dstAddr
	}
	if err != nil {
		sf.logger.Errorf("resolve %s failed: %v", dstAddr.FQDN, err)
		if cached, ok := resolvedCache.Load(flowKey); ok {
			if entry, ok := cached.(*resolvedEntry); ok {
				entry.lastSeen.Store(now)
				return entry.addr
			}
		}
	}
	return dstAddr
}
