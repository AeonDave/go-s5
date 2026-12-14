package compare

// A deliberately tiny SOCKS5 client that speaks raw bytes. Every server under
// test, and every workload, goes through this one implementation so the
// numbers compare servers and not clients. No library client is used.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	socksVer     = 5
	methodNoAuth = 0
	cmdConnect   = 1
	cmdUDPAssoc  = 3
	atypIPv4     = 1
	atypDomain   = 3
	atypIPv6     = 4

	// ioTimeout bounds every blocking read, write and handshake so that a
	// stalled or silently dropping server fails the benchmark instead of
	// hanging it.
	ioTimeout = 10 * time.Second
)

// replyError is returned when the server answers a request with REP != 0.
type replyError struct {
	cmd  string
	code byte
}

func (e *replyError) Error() string {
	return fmt.Sprintf("%s refused: REP=0x%02x (%s)", e.cmd, e.code, replyText(e.code))
}

func replyText(code byte) string {
	switch code {
	case 0x01:
		return "general failure"
	case 0x02:
		return "not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	}
	return "unknown"
}

// handshaker holds the scratch buffers for one client connection. It is not
// safe for concurrent use; reuse it for sequential handshakes.
type handshaker struct {
	req [64]byte
	rep [260]byte
}

// connect performs NoAuth greeting + CONNECT to dst on conn, optionally
// followed by payload, all in a single write. It then reads the method reply
// and the CONNECT reply (BND.ADDR length depends on ATYP) and returns without
// consuming anything beyond the reply, so tunnel data stays in the socket.
func (h *handshaker) connect(conn net.Conn, dst netip.AddrPort, payload []byte) error {
	a := dst.Addr().Unmap().As4()
	p := dst.Port()
	req := append(h.req[:0],
		socksVer, 1, methodNoAuth, // greeting
		socksVer, cmdConnect, 0, atypIPv4, a[0], a[1], a[2], a[3], byte(p>>8), byte(p))
	req = append(req, payload...)
	if err := conn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	_, err := h.readReplies(conn, "CONNECT")
	return err
}

// associate performs NoAuth greeting + UDP ASSOCIATE with DST 0.0.0.0:0 and
// returns the relay endpoint from BND.ADDR/BND.PORT. An unspecified BND.ADDR is
// replaced by the proxy's own IP, as ordinary clients do.
func (h *handshaker) associate(conn net.Conn) (netip.AddrPort, error) {
	req := append(h.req[:0],
		socksVer, 1, methodNoAuth,
		socksVer, cmdUDPAssoc, 0, atypIPv4, 0, 0, 0, 0, 0, 0)
	if err := conn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		return netip.AddrPort{}, err
	}
	if _, err := conn.Write(req); err != nil {
		return netip.AddrPort{}, fmt.Errorf("write UDP ASSOCIATE: %w", err)
	}
	bnd, err := h.readReplies(conn, "UDP ASSOCIATE")
	if err != nil {
		return netip.AddrPort{}, err
	}
	if !bnd.IsValid() {
		return netip.AddrPort{}, errors.New("UDP ASSOCIATE: BND.ADDR is not an IP address")
	}
	if bnd.Addr().IsUnspecified() {
		if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			bnd = netip.AddrPortFrom(ra.AddrPort().Addr().Unmap(), bnd.Port())
		}
	}
	return bnd, nil
}

// readReplies reads the 2-byte method reply and the request reply with exact
// reads, parsing the variable-length BND.ADDR according to ATYP. The returned
// AddrPort is invalid when BND.ADDR is a domain name.
func (h *handshaker) readReplies(r io.Reader, cmd string) (netip.AddrPort, error) {
	if _, err := io.ReadFull(r, h.rep[:2]); err != nil {
		return netip.AddrPort{}, fmt.Errorf("%s: read method reply: %w", cmd, err)
	}
	if h.rep[0] != socksVer || h.rep[1] != methodNoAuth {
		return netip.AddrPort{}, fmt.Errorf("%s: method reply % x, want 05 00", cmd, h.rep[:2])
	}
	if _, err := io.ReadFull(r, h.rep[:4]); err != nil {
		return netip.AddrPort{}, fmt.Errorf("%s: read reply header: %w", cmd, err)
	}
	if h.rep[0] != socksVer {
		return netip.AddrPort{}, fmt.Errorf("%s: reply version %d", cmd, h.rep[0])
	}
	if h.rep[1] != 0 {
		return netip.AddrPort{}, &replyError{cmd: cmd, code: h.rep[1]}
	}
	atyp := h.rep[3]
	var n int
	switch atyp {
	case atypIPv4:
		n = 4 + 2
	case atypIPv6:
		n = 16 + 2
	case atypDomain:
		if _, err := io.ReadFull(r, h.rep[:1]); err != nil {
			return netip.AddrPort{}, fmt.Errorf("%s: read BND.ADDR length: %w", cmd, err)
		}
		n = int(h.rep[0]) + 2
	default:
		return netip.AddrPort{}, fmt.Errorf("%s: unknown reply ATYP %d", cmd, atyp)
	}
	if _, err := io.ReadFull(r, h.rep[:n]); err != nil {
		return netip.AddrPort{}, fmt.Errorf("%s: read BND.ADDR/BND.PORT: %w", cmd, err)
	}
	port := uint16(h.rep[n-2])<<8 | uint16(h.rep[n-1])
	switch atyp {
	case atypIPv4:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(h.rep[:4])), port), nil
	case atypIPv6:
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(h.rep[:16])), port), nil
	}
	return netip.AddrPort{}, nil
}

// appendUDPHeader appends the SOCKS5 UDP request header for an IPv4 target.
func appendUDPHeader(b []byte, dst netip.AddrPort) []byte {
	a := dst.Addr().Unmap().As4()
	p := dst.Port()
	return append(b, 0, 0, 0, atypIPv4, a[0], a[1], a[2], a[3], byte(p>>8), byte(p))
}

// udpPayload returns the data part of a relayed datagram, parsing the header
// according to its ATYP.
func udpPayload(pkt []byte) ([]byte, error) {
	if len(pkt) < 4 {
		return nil, fmt.Errorf("short UDP datagram (%d bytes)", len(pkt))
	}
	if pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return nil, fmt.Errorf("unexpected UDP header RSV/FRAG % x", pkt[:3])
	}
	var hdr int
	switch pkt[3] {
	case atypIPv4:
		hdr = 4 + 4 + 2
	case atypIPv6:
		hdr = 4 + 16 + 2
	case atypDomain:
		if len(pkt) < 5 {
			return nil, errors.New("short UDP datagram")
		}
		hdr = 4 + 1 + int(pkt[4]) + 2
	default:
		return nil, fmt.Errorf("unknown UDP ATYP %d", pkt[3])
	}
	if len(pkt) < hdr {
		return nil, fmt.Errorf("short UDP header (%d < %d bytes)", len(pkt), hdr)
	}
	return pkt[hdr:], nil
}

// slidingDeadline keeps a deadline ahead of a long-lived connection without
// paying for a SetDeadline call on every operation: it re-arms only when more
// than half of the timeout has elapsed since the last arming.
type slidingDeadline struct {
	conn net.Conn
	next time.Time
}

func (d *slidingDeadline) touch() error {
	now := time.Now()
	if now.Before(d.next) {
		return nil
	}
	d.next = now.Add(ioTimeout / 2)
	return d.conn.SetDeadline(now.Add(ioTimeout))
}
