// Package udp exposes utilities for managing SOCKS5 UDP ASSOCIATE sessions
// negotiated by the client library. It offers high-level helpers to interact
// with the relay socket while preserving datagram semantics.
package udp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/AeonDave/go-s5/client/internal/logging"
	"github.com/AeonDave/go-s5/protocol"
)

// Association represents an established UDP ASSOCIATE session managed by the
// SOCKS5 client. It exposes helpers to interact with the relay and utilities
// to present the association as a standard net.PacketConn.
type Association struct {
	// Conn is the local UDP socket bound during the ASSOCIATE request.
	// It remains exported for callers that need low-level access to the
	// socket itself.
	Conn *net.UDPConn
	// RelayAddr is the UDP endpoint advertised by the SOCKS server.
	RelayAddr *net.UDPAddr
	logger    logging.Logger

	scratchPool *sync.Pool

	keepAliveMu       sync.Mutex
	closed            bool
	keepAliveInterval time.Duration
	keepAlivePayload  []byte
	keepAliveCancel   context.CancelFunc
	keepAliveDone     chan struct{}
}

const datagramOverhead = 4 + 1 + 255 + 2 // RSV(2)+FRAG(1)+ATYP(1) + LEN(1)+max_domain(255)+PORT(2)
const (
	defaultScratchSize    = 2048 + datagramOverhead
	maxPooledScratchBytes = 64*1024 + datagramOverhead
)

// Option configures a UDP association helper.
type Option func(*Association)

// NewAssociation constructs an Association from the negotiated UDP socket and
// relay address.
func NewAssociation(conn *net.UDPConn, relay *net.UDPAddr, opts ...Option) (*Association, error) {
	if conn == nil {
		return nil, errors.New("nil UDP connection")
	}
	if relay == nil {
		return nil, errors.New("nil relay address")
	}
	a := &Association{
		Conn:             conn,
		RelayAddr:        relay,
		logger:           logging.NewNop(),
		keepAlivePayload: []byte{0},
		scratchPool:      &sync.Pool{New: func() any { return make([]byte, defaultScratchSize) }},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	if a.scratchPool == nil {
		a.scratchPool = &sync.Pool{New: func() any { return make([]byte, defaultScratchSize) }}
	}
	if a.logger == nil {
		a.logger = logging.NewNop()
	}
	a.keepAliveMu.Lock()
	if a.keepAliveInterval > 0 {
		a.startKeepAliveLocked()
	}
	a.keepAliveMu.Unlock()
	return a, nil
}

// WithLogger installs a logger used for keep-alive diagnostics. Passing nil
// silences all output.
func WithLogger(l logging.Logger) Option {
	return func(a *Association) {
		if l == nil {
			a.logger = logging.NewNop()
			return
		}
		a.logger = l
	}
}

// WithKeepAlive enables periodic keep-alive datagrams using the provided
// interval and payload. When interval is non-positive, keep-alives remain
// disabled. Payload defaults to a single zero byte when nil or empty.
func WithKeepAlive(interval time.Duration, payload []byte) Option {
	return func(a *Association) {
		a.keepAliveInterval = interval
		if len(payload) == 0 {
			a.keepAlivePayload = []byte{0}
			return
		}
		a.keepAlivePayload = append([]byte(nil), payload...)
	}
}

// WithScratchPool overrides the buffer pool used to stage datagrams before
// parsing. It is primarily intended for tests that want to observe allocation
// behavior.
func WithScratchPool(pool *sync.Pool) Option {
	return func(a *Association) {
		if pool != nil {
			a.scratchPool = pool
		}
	}
}

// Close shuts down the underlying UDP socket. It does not touch the control
// TCP connection that negotiated the association.
func (a *Association) Close() error {
	if a == nil {
		return nil
	}
	a.keepAliveMu.Lock()
	if a.closed || a.Conn == nil {
		a.keepAliveMu.Unlock()
		return nil
	}
	a.closed = true
	cancel, done := a.stopKeepAliveLocked()
	a.keepAliveMu.Unlock()
	// Keep the socket pointer immutable: net.UDPConn.Close is safe alongside
	// pending packet reads, writes and deadline updates.
	err := a.Conn.Close()
	if cancel != nil {
		cancel()
		<-done
	}
	return err
}

// RelayAddress returns a defensive copy of the relay address advertised by the
// SOCKS server. Mutating the returned value does not affect the association.
func (a *Association) RelayAddress() *net.UDPAddr {
	if a == nil || a.RelayAddr == nil {
		return nil
	}
	cp := *a.RelayAddr
	if cp.IP != nil {
		cp.IP = append(net.IP(nil), cp.IP...)
	}
	return &cp
}

// LocalAddr exposes the address of the local UDP socket used for the
// association.
func (a *Association) LocalAddr() net.Addr {
	if a == nil || a.Conn == nil {
		return nil
	}
	return a.Conn.LocalAddr()
}

// SetDeadline applies a deadline to the underlying UDP socket.
func (a *Association) SetDeadline(t time.Time) error {
	if a == nil || a.Conn == nil {
		return errors.New("invalid UDP association")
	}
	return a.Conn.SetDeadline(t)
}

// SetReadDeadline applies a read deadline to the underlying UDP socket.
func (a *Association) SetReadDeadline(t time.Time) error {
	if a == nil || a.Conn == nil {
		return errors.New("invalid UDP association")
	}
	return a.Conn.SetReadDeadline(t)
}

// SetWriteDeadline applies a write deadline to the underlying UDP socket.
func (a *Association) SetWriteDeadline(t time.Time) error {
	if a == nil || a.Conn == nil {
		return errors.New("invalid UDP association")
	}
	return a.Conn.SetWriteDeadline(t)
}

// WriteTo sends a datagram and returns the payload byte count, excluding the SOCKS header.
func (a *Association) WriteTo(dst protocol.AddrSpec, payload []byte) (int, error) {
	if a == nil || a.Conn == nil || a.RelayAddr == nil {
		return 0, errors.New("invalid UDP association")
	}
	dg := protocol.Datagram{RSV: 0, Frag: 0, DstAddr: dst, Data: payload}
	size := dg.WireSize()
	if size == 0 {
		return 0, errors.New("invalid UDP destination")
	}
	scratch := a.borrowScratch(size)
	defer a.releaseScratch(scratch)
	n, err := a.Conn.WriteToUDP(dg.AppendBytes(scratch[:0]), a.RelayAddr)
	if err != nil {
		return 0, err
	}
	if n != size {
		return 0, io.ErrShortWrite
	}
	return len(payload), nil
}

// WriteToAddr is a convenience wrapper around WriteTo that accepts a
// host:port string and handles the AddrSpec encoding.
func (a *Association) WriteToAddr(address string, payload []byte) (int, error) {
	spec, err := protocol.ParseAddrSpec(address)
	if err != nil {
		return 0, fmt.Errorf("parse address: %w", err)
	}
	return a.WriteTo(spec, payload)
}

// ReadFrom receives the next datagram from the relay, copying its payload
// into buf. dst is the remote endpoint the relay received it from and from
// is the relay. Datagrams from any other source, which the association's
// open UDP port would otherwise let anyone inject, and fragments are skipped.
func (a *Association) ReadFrom(buf []byte) (n int, dst protocol.AddrSpec, from *net.UDPAddr, err error) {
	if a == nil || a.Conn == nil || a.RelayAddr == nil {
		err = errors.New("invalid UDP association")
		return
	}
	scratch := a.borrowScratch(len(buf) + datagramOverhead)
	defer a.releaseScratch(scratch)
	readArea := scratch[:cap(scratch)]
	relay := a.RelayAddr.AddrPort()
	relay = netip.AddrPortFrom(relay.Addr().Unmap().WithZone(""), relay.Port())
	for {
		rn, src, rerr := a.Conn.ReadFromUDPAddrPort(readArea)
		if rerr != nil {
			err = rerr
			return
		}
		if netip.AddrPortFrom(src.Addr().Unmap().WithZone(""), src.Port()) != relay {
			continue
		}
		dg, perr := protocol.ParseDatagram(readArea[:rn])
		if perr != nil {
			err = perr
			return
		}
		if dg.Frag != 0 {
			continue
		}
		if len(dg.Data) > len(buf) {
			err = io.ErrShortBuffer
			return
		}
		copy(buf, dg.Data)
		return len(dg.Data), dg.DstAddr, a.RelayAddr, nil
	}
}

// PacketConn exposes the UDP association as a net.PacketConn implementation
// that automatically handles SOCKS5 datagram encapsulation.
func (a *Association) PacketConn() net.PacketConn {
	return &relayPacketConn{assoc: a}
}

// Addr is a net.Addr implementation backed by a SOCKS5 AddrSpec. It allows
// callers to address UDP destinations that are not representable as *net.UDPAddr
// (for example, FQDN endpoints).
type Addr struct {
	AddrSpec protocol.AddrSpec
}

// Network implements net.Addr.
func (a Addr) Network() string { return "socks5+udp" }

// String implements net.Addr.
func (a Addr) String() string { return a.AddrSpec.String() }

// ParseAddr parses host:port into an Addr using SOCKS5 address rules.
func ParseAddr(address string) (Addr, error) {
	spec, err := protocol.ParseAddrSpec(address)
	if err != nil {
		return Addr{}, err
	}
	return Addr{AddrSpec: spec}, nil
}

type relayPacketConn struct {
	assoc *Association
}

func (r *relayPacketConn) ensureAssoc() error {
	if r == nil || r.assoc == nil || r.assoc.Conn == nil {
		return errors.New("invalid UDP association")
	}
	return nil
}

func (r *relayPacketConn) ReadFrom(b []byte) (n int, addr net.Addr, err error) {
	if err = r.ensureAssoc(); err != nil {
		return 0, nil, err
	}
	n, spec, _, err := r.assoc.ReadFrom(b)
	if err != nil {
		return 0, nil, err
	}
	return n, Addr{AddrSpec: spec}, nil
}

func (r *relayPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if err := r.ensureAssoc(); err != nil {
		return 0, err
	}
	spec, err := addrSpecFromNetAddr(addr)
	if err != nil {
		return 0, err
	}
	return r.assoc.WriteTo(spec, b)
}

func (r *relayPacketConn) Close() error {
	if r == nil || r.assoc == nil {
		return nil
	}
	return r.assoc.Close()
}

func (r *relayPacketConn) LocalAddr() net.Addr {
	if r == nil || r.assoc == nil {
		return nil
	}
	return r.assoc.LocalAddr()
}

func (r *relayPacketConn) SetDeadline(t time.Time) error {
	if err := r.ensureAssoc(); err != nil {
		return err
	}
	return r.assoc.SetDeadline(t)
}

func (r *relayPacketConn) SetReadDeadline(t time.Time) error {
	if err := r.ensureAssoc(); err != nil {
		return err
	}
	return r.assoc.SetReadDeadline(t)
}

func (r *relayPacketConn) SetWriteDeadline(t time.Time) error {
	if err := r.ensureAssoc(); err != nil {
		return err
	}
	return r.assoc.SetWriteDeadline(t)
}

func addrSpecFromNetAddr(addr net.Addr) (protocol.AddrSpec, error) {
	switch v := addr.(type) {
	case Addr:
		return v.AddrSpec, nil
	case *Addr:
		if v == nil {
			return protocol.AddrSpec{}, errors.New("nil UDP addr")
		}
		return v.AddrSpec, nil
	case *net.UDPAddr:
		if v == nil {
			return protocol.AddrSpec{}, errors.New("nil UDP addr")
		}
		spec := protocol.AddrSpec{IP: append(net.IP(nil), v.IP...), Port: v.Port}
		if v.IP.To4() != nil {
			spec.AddrType = protocol.ATYPIPv4
		} else {
			spec.AddrType = protocol.ATYPIPv6
		}
		return spec, nil
	default:
		return protocol.AddrSpec{}, fmt.Errorf("unsupported address type %T", addr)
	}
}

func (a *Association) borrowScratch(size int) []byte {
	if size < defaultScratchSize {
		size = defaultScratchSize
	}
	if a.scratchPool != nil {
		if buf, ok := a.scratchPool.Get().([]byte); ok && buf != nil {
			if cap(buf) >= size {
				return buf[:size]
			}
			a.scratchPool.Put(buf)
		}
	}
	return make([]byte, size)
}

func (a *Association) releaseScratch(buf []byte) {
	if buf == nil {
		return
	}
	if cap(buf) > maxPooledScratchBytes {
		return
	}
	if a.scratchPool != nil {
		a.scratchPool.Put(buf[:cap(buf)])
	}
}

// ConfigureKeepAlive updates the keep-alive settings for the association and
// restarts the background loop if required.
func (a *Association) ConfigureKeepAlive(interval time.Duration, payload []byte) {
	if a == nil {
		return
	}
	a.keepAliveMu.Lock()
	if a.closed {
		a.keepAliveMu.Unlock()
		return
	}
	a.keepAliveInterval = interval
	if len(payload) == 0 {
		a.keepAlivePayload = []byte{0}
	} else {
		a.keepAlivePayload = append([]byte(nil), payload...)
	}
	cancel, done := a.stopKeepAliveLocked()
	shouldStart := a.keepAliveInterval > 0
	a.keepAliveMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}

	if shouldStart {
		a.keepAliveMu.Lock()
		a.startKeepAliveLocked()
		a.keepAliveMu.Unlock()
	}
}

func (a *Association) stopKeepAliveLocked() (context.CancelFunc, chan struct{}) {
	cancel := a.keepAliveCancel
	done := a.keepAliveDone
	a.keepAliveCancel = nil
	a.keepAliveDone = nil
	return cancel, done
}

func (a *Association) startKeepAliveLocked() {
	if a.closed || a.keepAliveInterval <= 0 || a.Conn == nil || a.RelayAddr == nil {
		return
	}
	if a.keepAliveCancel != nil {
		return
	}
	payload := append([]byte(nil), a.keepAlivePayload...)
	if len(payload) == 0 {
		payload = []byte{0}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	a.keepAliveCancel = cancel
	a.keepAliveDone = done
	conn := a.Conn
	relay := a.RelayAddr
	interval := a.keepAliveInterval
	logger := a.logger

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := conn.WriteToUDP(payload, relay); err != nil {
					logger.Errorf("udp keepalive: send failed: %v", err)
				} else {
					logger.Debugf("udp keepalive: sent %d byte(s) to %s", len(payload), relay)
				}
			}
		}
	}()
}
